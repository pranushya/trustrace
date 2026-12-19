from typing import Optional
from sqlalchemy.orm import Session
from app.models.models import AuditLog


def record_audit_log(
    db: Session,
    *,
    user_id: Optional[int],
    actor_name: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: Optional[str] = None,
    details: Optional[str] = None,
    ip_address: Optional[str] = "127.0.0.1",
) -> AuditLog:
    entry = AuditLog(
        user_id=user_id,
        actor_name=actor_name,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        details=details,
        ip_address=ip_address,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry
