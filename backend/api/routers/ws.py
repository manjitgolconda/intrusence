"""
Authenticated WebSocket Endpoints:
  /ws/traffic
  /ws/flows
  /ws/alerts
  /ws/statistics
  /ws/system-health
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

from backend.db import session as db_session
from backend.utils.security import get_user_from_token
from backend.websocket.connection_manager import VALID_CHANNELS, ws_manager

router = APIRouter(tags=["WebSockets"])


@router.websocket("/ws/{channel}")
async def ws_stream(
    websocket: WebSocket,
    channel: str,
    token: str = Query(default=""),
):
    if channel not in VALID_CHANNELS:
        await websocket.close(code=1008, reason="Unknown channel")
        return

    if not token or db_session.SessionLocal is None:
        await websocket.close(code=1008, reason="Authentication required")
        return

    db = db_session.SessionLocal()
    try:
        user = get_user_from_token(token, db)
    finally:
        db.close()

    if user is None or not getattr(user, "is_active", True):
        await websocket.close(code=1008, reason="Invalid or expired token")
        return

    await ws_manager.connect(
        channel,
        websocket,
        user_id=user.id,
        username=user.username,
        role=user.role,
    )
    try:
        while True:
            try:
                msg = await asyncio.wait_for(websocket.receive_text(), timeout=25.0)
                if msg.strip().lower() == "ping":
                    await websocket.send_json({"type": "pong", "channel": channel})
            except asyncio.TimeoutError:
                # Server heartbeat
                await websocket.send_json({"type": "heartbeat", "channel": channel})
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        ws_manager.disconnect(channel, websocket)
