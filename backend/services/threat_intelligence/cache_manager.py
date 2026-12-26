"""
SQLite Lookup Cache Manager for Threat Intelligence Providers.

Supports positive TTL, negative-result TTL, hit/miss metrics, and expiration cleanup.
"""

from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.db.models import IntelligenceLookupCache


def _aware_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


class TICacheManager:
    """SQLite-backed TI cache with in-memory hit/miss counters."""

    def __init__(self, positive_ttl_s: int = 86400, negative_ttl_s: int = 3600) -> None:
        self.positive_ttl_s = max(60, int(positive_ttl_s))
        self.negative_ttl_s = max(60, int(negative_ttl_s))
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def get(
        self,
        db: Session | None,
        provider: str,
        indicator_type: str,
        indicator_value: str,
        now_utc: datetime | None = None,
    ) -> dict[str, Any] | None:
        if db is None:
            return None
        now = _aware_utc(now_utc) or datetime.now(timezone.utc)
        row = (
            db.query(IntelligenceLookupCache)
            .filter(
                IntelligenceLookupCache.provider == provider,
                IntelligenceLookupCache.indicator_type == indicator_type,
                IntelligenceLookupCache.indicator_value == indicator_value,
            )
            .order_by(IntelligenceLookupCache.fetched_at.desc())
            .first()
        )
        if row is None:
            with self._lock:
                self.misses += 1
            return None
        exp = _aware_utc(row.expires_at)
        if exp is None or exp <= now:
            with self._lock:
                self.misses += 1
            return None
        with self._lock:
            self.hits += 1
        data = dict(row.response_json or {})
        data["cached"] = True
        return data

    def set(
        self,
        db: Session | None,
        provider: str,
        indicator_type: str,
        indicator_value: str,
        hit: bool,
        response_dict: dict[str, Any],
        ttl_s: int | None = None,
        now_utc: datetime | None = None,
        commit: bool = False,
    ) -> None:
        if db is None:
            return
        now = _aware_utc(now_utc) or datetime.now(timezone.utc)
        ttl = int(ttl_s) if ttl_s is not None else (self.positive_ttl_s if hit else self.negative_ttl_s)
        expires = now + timedelta(seconds=max(1, ttl))

        row = (
            db.query(IntelligenceLookupCache)
            .filter(
                IntelligenceLookupCache.provider == provider,
                IntelligenceLookupCache.indicator_type == indicator_type,
                IntelligenceLookupCache.indicator_value == indicator_value,
            )
            .first()
        )
        if row is None:
            row = IntelligenceLookupCache(
                provider=provider,
                indicator_type=indicator_type,
                indicator_value=indicator_value,
                hit=bool(hit),
                response_json=response_dict,
                fetched_at=now,
                expires_at=expires,
            )
            db.add(row)
        else:
            row.hit = bool(hit)
            row.response_json = response_dict
            row.fetched_at = now
            row.expires_at = expires
        if commit:
            db.commit()

    def purge_expired(self, db: Session, now_utc: datetime | None = None) -> int:
        now = _aware_utc(now_utc) or datetime.now(timezone.utc)
        deleted = db.query(IntelligenceLookupCache).filter(IntelligenceLookupCache.expires_at <= now).delete()
        db.commit()
        return int(deleted or 0)

    def stats(self, db: Session | None = None) -> dict[str, Any]:
        with self._lock:
            h, m = self.hits, self.misses
        total_req = h + m
        entry_count = db.query(IntelligenceLookupCache).count() if db is not None else 0
        return {
            "entries": entry_count,
            "hits": h,
            "misses": m,
            "hit_rate_pct": round(h * 100.0 / total_req, 2) if total_req else 0.0,
            "positive_ttl_s": self.positive_ttl_s,
            "negative_ttl_s": self.negative_ttl_s,
        }
