from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlmodel import Session, col, select

from app.api.deps import get_current_principal
from app.shared.auth import Principal
from app.shared.db import get_session
from app.shared.db.models import Notification
from app.shared.db.models.base import as_utc
from app.shared.errors import NotFoundError

router = APIRouter(prefix="/notifications", tags=["Notifications"])


@router.get("", summary="My notifications")
def mine(unread_only: bool = False, p: Principal = Depends(get_current_principal),
         session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    q = select(Notification).where(Notification.recipient_id == p.user_id)
    if unread_only:
        q = q.where(Notification.read_status == False)  # noqa: E712
    rows = session.exec(q.order_by(col(Notification.id).desc()).limit(100)).all()
    return [{"id": n.id, "type": n.notification_type, "message": n.message, "resource": n.related_resource_id,
             "read": n.read_status, "at": as_utc(n.created_at).isoformat()} for n in rows]  # type: ignore[union-attr]


@router.post("/{notification_id}/read", status_code=204, summary="Mark as read")
def mark_read(notification_id: int, p: Principal = Depends(get_current_principal),
              session: Session = Depends(get_session)) -> None:
    n = session.get(Notification, notification_id)
    if n is None or n.recipient_id != p.user_id:
        raise NotFoundError("Notification not found.")
    n.read_status = True
    session.add(n)
    session.commit()
