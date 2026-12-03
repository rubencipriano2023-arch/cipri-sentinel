from sqlalchemy.orm import Session
from app.models.entities import AuditEvent

def record_event(db: Session, username: str, action: str, detail: str = "") -> None:
    db.add(AuditEvent(username=username, action=action, detail=detail[:2000]))
    db.commit()
