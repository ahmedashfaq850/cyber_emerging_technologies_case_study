"""In-app notifications (PRD 10 phase 10). No email infrastructure in the prototype."""

from __future__ import annotations

from sqlmodel import Session

from app.shared.db.models import Notification


def notify(session: Session, recipient_id: int | None, kind: str, message: str, resource_id: str | None = None) -> None:
    if recipient_id is None:
        return
    session.add(Notification(recipient_id=recipient_id, notification_type=kind, message=message[:500],
                             related_resource_id=resource_id))
