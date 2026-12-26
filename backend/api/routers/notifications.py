"""
Authenticated Notification Center & Preferences REST API Router.

Per-user notification read/dismiss state is strictly isolated from Alert investigation
status (dismissing or reading a notification NEVER resolves or acknowledges the alert).
"""

from __future__ import annotations

from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.db.models import AlertNotification, User, UserNotificationState
from backend.db.session import get_db
from backend.services.notification_service import (
    get_or_create_preferences,
    serialize_notification,
    serialize_preferences,
)
from backend.utils.datetime_utils import utc_now
from backend.utils.security import get_current_user

router = APIRouter(prefix="/api/notifications", tags=["Notifications"])


class NotificationPreferencesUpdate(BaseModel):
    min_popup_severity: Optional[Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]] = None
    sound_enabled: Optional[bool] = None
    sound_volume: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    medium_duration_sec: Optional[int] = Field(default=None, ge=3, le=60)
    high_duration_sec: Optional[int] = Field(default=None, ge=5, le=120)
    critical_persistent: Optional[bool] = None
    max_visible_popups: Optional[int] = Field(default=None, ge=1, le=6)
    display_mode: Optional[Literal["compact", "detailed"]] = None
    browser_notifications_enabled: Optional[bool] = None
    quiet_mode: Optional[bool] = None
    critical_override_quiet: Optional[bool] = None


def _unread_count_for_user(db: Session, user_id: int) -> int:
    total = db.query(AlertNotification).count()
    read_cnt = (
        db.query(UserNotificationState)
        .filter(UserNotificationState.user_id == user_id, UserNotificationState.is_read.is_(True))
        .count()
    )
    return max(0, total - read_cnt)


@router.get("")
def list_notifications(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    unread_only: bool = Query(default=False),
    severity: Optional[str] = Query(default=None),
    data_source: Optional[str] = Query(default=None),
    since_id: Optional[int] = Query(default=None, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
):
    q = db.query(AlertNotification).order_by(desc(AlertNotification.id))
    if severity and severity.upper() != "ALL":
        q = q.filter(AlertNotification.severity == severity.upper())
    if data_source and data_source.lower() != "all":
        q = q.filter(AlertNotification.data_source == data_source.lower())
    if since_id is not None:
        q = q.filter(AlertNotification.id > since_id)

    # Fetch slightly wider when filtering unread_only per-user
    fetch_lim = min(limit * 3, 500) if unread_only else limit
    notifs = q.limit(fetch_lim).all()
    ids = [n.id for n in notifs]
    state_map: dict[int, UserNotificationState] = {}
    if ids:
        states = (
            db.query(UserNotificationState)
            .filter(
                UserNotificationState.user_id == current_user.id,
                UserNotificationState.notification_id.in_(ids),
            )
            .all()
        )
        state_map = {s.notification_id: s for s in states}

    items = []
    for n in notifs:
        st = state_map.get(n.id)
        if unread_only and st is not None and st.is_read:
            continue
        items.append(serialize_notification(n, st))
        if len(items) >= limit:
            break

    latest_row = db.query(AlertNotification.id).order_by(desc(AlertNotification.id)).first()
    return {
        "items": items,
        "unread_count": _unread_count_for_user(db, current_user.id),
        "latest_id": int(latest_row[0]) if latest_row else 0,
    }


@router.get("/unread-count")
def get_unread_count(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    latest_row = db.query(AlertNotification.id).order_by(desc(AlertNotification.id)).first()
    return {
        "unread_count": _unread_count_for_user(db, current_user.id),
        "latest_id": int(latest_row[0]) if latest_row else 0,
    }


@router.post("/{notification_id}/read")
def mark_notification_read(
    notification_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    notif = db.query(AlertNotification).filter(AlertNotification.id == notification_id).first()
    if notif is None:
        raise HTTPException(status_code=404, detail="Notification not found")

    st = (
        db.query(UserNotificationState)
        .filter(
            UserNotificationState.user_id == current_user.id,
            UserNotificationState.notification_id == notification_id,
        )
        .first()
    )
    now = utc_now()
    if st is None:
        st = UserNotificationState(
            user_id=current_user.id,
            notification_id=notification_id,
            is_read=True,
            read_at=now,
        )
        db.add(st)
    else:
        st.is_read = True
        st.read_at = st.read_at or now
    db.commit()
    return {"ok": True, "notification_id": notification_id, "unread_count": _unread_count_for_user(db, current_user.id)}


@router.post("/read-all")
def mark_all_notifications_read(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    all_ids = [r[0] for r in db.query(AlertNotification.id).all()]
    if not all_ids:
        return {"ok": True, "marked": 0, "unread_count": 0}

    existing_rows = (
        db.query(UserNotificationState)
        .filter(
            UserNotificationState.user_id == current_user.id,
            UserNotificationState.notification_id.in_(all_ids),
        )
        .all()
    )
    existing_map = {r.notification_id: r for r in existing_rows}
    now = utc_now()
    marked = 0
    for nid in all_ids:
        st = existing_map.get(nid)
        if st is None:
            db.add(UserNotificationState(
                user_id=current_user.id,
                notification_id=nid,
                is_read=True,
                read_at=now,
            ))
            marked += 1
        elif not st.is_read:
            st.is_read = True
            st.read_at = now
            marked += 1
    db.commit()
    return {"ok": True, "marked": marked, "unread_count": 0}


@router.post("/{notification_id}/dismiss")
def dismiss_notification(
    notification_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Dismiss popup visibility ONLY for this user — never modifies underlying Alert status."""
    notif = db.query(AlertNotification).filter(AlertNotification.id == notification_id).first()
    if notif is None:
        raise HTTPException(status_code=404, detail="Notification not found")

    st = (
        db.query(UserNotificationState)
        .filter(
            UserNotificationState.user_id == current_user.id,
            UserNotificationState.notification_id == notification_id,
        )
        .first()
    )
    now = utc_now()
    if st is None:
        st = UserNotificationState(
            user_id=current_user.id,
            notification_id=notification_id,
            is_read=False,
            is_dismissed=True,
            dismissed_at=now,
        )
        db.add(st)
    else:
        st.is_dismissed = True
        st.dismissed_at = now
    db.commit()
    return {"ok": True, "notification_id": notification_id, "alert_id": notif.alert_id}


@router.get("/preferences")
def get_notification_preferences(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    pref = get_or_create_preferences(db, current_user.id)
    return serialize_preferences(pref)


@router.put("/preferences")
def update_notification_preferences(
    body: NotificationPreferencesUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    pref = get_or_create_preferences(db, current_user.id)
    updates = body.model_dump(exclude_none=True)
    for k, v in updates.items():
        setattr(pref, k, v)
    pref.updated_at = utc_now()
    db.commit()
    db.refresh(pref)
    return serialize_preferences(pref)
