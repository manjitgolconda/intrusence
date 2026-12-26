"""
Authenticated FastAPI WebSocket Connection Manager.

Supports channels:
  - /ws/traffic
  - /ws/flows
  - /ws/alerts
  - /ws/statistics
  - /ws/system-health

Features: JWT authentication, bounded per-client send handling, clean disconnect
cleanup, heartbeat support, and broadcast helpers callable from background threads.
"""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from fastapi import WebSocket

from backend.utils.datetime_utils import serialize_utc, utc_now

logger = logging.getLogger("ainids.ws")

VALID_CHANNELS = {"traffic", "flows", "alerts", "statistics", "system-health", "enrichment"}


class ConnectionManager:
    def __init__(self) -> None:
        self._channels: dict[str, set[WebSocket]] = defaultdict(set)
        self._meta: dict[WebSocket, dict[str, Any]] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(
        self,
        channel: str,
        websocket: WebSocket,
        *,
        user_id: int | None = None,
        username: str | None = None,
        role: str | None = None,
    ) -> None:
        await websocket.accept()
        self._channels[channel].add(websocket)
        self._meta[websocket] = {
            "user_id": user_id,
            "username": username,
            "role": (role or "viewer").lower(),
        }
        logger.debug("WS connected to '%s' (clients=%d)", channel, len(self._channels[channel]))

    def disconnect(self, channel: str, websocket: WebSocket) -> None:
        self._channels[channel].discard(websocket)
        self._meta.pop(websocket, None)

    async def broadcast(
        self,
        channel: str,
        payload: dict[str, Any],
        *,
        allowed_roles: tuple[str, ...] | None = None,
    ) -> None:
        clients = list(self._channels.get(channel, ()))
        if not clients:
            return
        message = {
            "channel": channel,
            "timestamp": serialize_utc(utc_now(), include_ms=True),
            "data": payload,
        }
        roles_norm = {r.lower() for r in allowed_roles} if allowed_roles else None
        dead: list[WebSocket] = []
        for ws in clients:
            if roles_norm is not None:
                meta = self._meta.get(ws) or {}
                if meta.get("role") not in roles_norm:
                    continue
            try:
                await asyncio.wait_for(ws.send_json(message), timeout=1.0)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._channels[channel].discard(ws)
            self._meta.pop(ws, None)

    def broadcast_threadsafe(
        self,
        channel: str,
        payload: dict[str, Any],
        *,
        allowed_roles: tuple[str, ...] | None = None,
    ) -> None:
        """Schedule a broadcast safely from the capture/processing background thread."""
        if self._loop is None or not self._channels.get(channel):
            return
        try:
            asyncio.run_coroutine_threadsafe(
                self.broadcast(channel, payload, allowed_roles=allowed_roles),
                self._loop,
            )
        except Exception:
            pass

    def connection_counts(self) -> dict[str, int]:
        return {ch: len(self._channels.get(ch, ())) for ch in sorted(VALID_CHANNELS)}


ws_manager = ConnectionManager()
