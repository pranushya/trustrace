from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.config import settings
from app.database.session import get_db
from app.models.models import (
    AuditLog,
    DetectedDevice,
    Incident,
    Network,
    SecurityAlert,
    User,
)
from app.security.auth import get_current_user, require_admin
from app.services.audit import record_audit_log
from app.services.demo_seeder import seed_demo_environment

router = APIRouter(prefix="/api/system", tags=["System"])


@router.get("/status")
def get_system_status(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    primary_network = db.query(Network).order_by(Network.id.asc()).first()
    open_alerts = db.query(SecurityAlert).filter(SecurityAlert.status == "open").count()
    critical_alerts = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.status == "open", SecurityAlert.severity == "critical")
        .count()
    )
    unknown_devices = (
        db.query(DetectedDevice)
        .filter(DetectedDevice.classification.in_(["unknown", "suspicious"]))
        .count()
    )
    open_incidents = (
        db.query(Incident).filter(Incident.status.in_(["open", "investigating"])).count()
    )

    health = "healthy"
    if critical_alerts > 0 or open_incidents > 0:
        health = "attention_required"
    elif open_alerts > 0 or unknown_devices > 0:
        health = "elevated"

    return {
        "app_name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "engine_status": "operational",
        "health": health,
        "monitoring_mode": primary_network.monitoring_mode if primary_network else "demo_imported",
        "is_demo_environment": bool(primary_network.is_demo) if primary_network else True,
        "authorized_network_control_enabled": (
            bool(primary_network.authorized_control_enabled)
            if primary_network
            else settings.AUTHORIZED_NETWORK_CONTROL_ENABLED
        ),
        "network_control_provider": settings.NETWORK_CONTROL_PROVIDER,
        "open_alerts": open_alerts,
        "critical_alerts": critical_alerts,
        "unknown_devices": unknown_devices,
        "open_incidents": open_incidents,
        "server_time_utc": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/notifications")
def get_notifications(
    limit: int = 12,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    items = []

    if current_user.role == "admin":
        alerts = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.status.in_(["open", "acknowledged"]))
            .order_by(SecurityAlert.detected_at.desc())
            .limit(min(limit, 20))
            .all()
        )
        for alert in alerts:
            items.append(
                {
                    "id": f"alert-{alert.id}",
                    "type": "security_alert",
                    "severity": alert.severity,
                    "title": alert.title,
                    "detail": f"{alert.source_ip or 'N/A'} · {alert.category.replace('_', ' ')}",
                    "timestamp": alert.detected_at.isoformat() if alert.detected_at else None,
                    "route": "/threats",
                }
            )

        unknowns = (
            db.query(DetectedDevice)
            .filter(DetectedDevice.classification == "unknown")
            .order_by(DetectedDevice.last_seen_at.desc())
            .limit(5)
            .all()
        )
        for dev in unknowns:
            items.append(
                {
                    "id": f"device-{dev.id}",
                    "type": "unknown_device",
                    "severity": "warning",
                    "title": f"Unfamiliar device: {dev.hostname or dev.ip_address}",
                    "detail": f"IP {dev.ip_address} · MAC {dev.mac_address or 'Unknown'}",
                    "timestamp": dev.last_seen_at.isoformat() if dev.last_seen_at else None,
                    "route": "/intruders",
                }
            )
    else:
        items.append(
            {
                "id": "emp-status",
                "type": "info",
                "severity": "info",
                "title": "Workspace security monitoring active",
                "detail": "Contact Security Administration if your device IP or MAC changes.",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "route": "/dashboard",
            }
        )

    items.sort(key=lambda x: x["timestamp"] or "", reverse=True)
    return {"notifications": items[:limit], "unread_count": len(items[:limit])}


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = 50,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(AuditLog)
        .order_by(AuditLog.created_at.desc())
        .limit(min(limit, 200))
        .all()
    )
    return [
        {
            "id": r.id,
            "actor_name": r.actor_name,
            "actor_role": r.actor_role,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "details": r.details,
            "ip_address": r.ip_address,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@router.post("/demo/reset")
def reset_demo_data(
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    res = seed_demo_environment(db, force_reset=True)
    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="DEMO_DATA_RESET",
        resource_type="system",
        resource_id="demo",
        details="Administrator reset demonstration scenarios and telemetry.",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {"message": "Demonstration environment reset to clean baseline.", **res}
