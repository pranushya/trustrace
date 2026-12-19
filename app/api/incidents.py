import json
from datetime import datetime, timezone
from typing import Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.models import (
    Incident,
    InvestigationEvent,
    SecurityAlert,
    User,
)
from app.security.auth import get_current_user, require_admin
from app.services.audit import record_audit_log
from app.services.investigation_engine import run_autonomous_investigation

router = APIRouter(prefix="/api/incidents", tags=["Incident Investigation"])


class IncidentStatusUpdate(BaseModel):
    status: Literal["open", "investigating", "resolved"]


def _serialize_incident(inc: Incident, include_details: bool = False) -> dict:
    findings = None
    if inc.findings_json:
        try:
            findings = json.loads(inc.findings_json)
        except Exception:
            findings = None

    data = {
        "id": inc.id,
        "incident_code": inc.incident_code,
        "network_id": inc.network_id,
        "title": inc.title,
        "incident_type": inc.incident_type,
        "affected_device_uid": inc.affected_device_uid,
        "affected_ip": inc.affected_ip,
        "risk_level": inc.risk_level,
        "status": inc.status,
        "summary": inc.summary,
        "findings": findings,
        "detected_at": inc.detected_at.isoformat() if inc.detected_at else None,
        "investigated_at": inc.investigated_at.isoformat() if inc.investigated_at else None,
        "resolved_at": inc.resolved_at.isoformat() if inc.resolved_at else None,
        "is_demo": inc.is_demo,
        "related_alert_count": len(inc.alerts),
    }
    if include_details:
        data["related_alerts"] = [
            {
                "id": a.id,
                "alert_code": a.alert_code,
                "title": a.title,
                "category": a.category,
                "severity": a.severity,
                "detection_method": a.detection_method,
                "anomaly_score": a.anomaly_score,
                "status": a.status,
                "detected_at": a.detected_at.isoformat() if a.detected_at else None,
            }
            for a in inc.alerts
        ]
        events = sorted(inc.investigation_events, key=lambda e: e.event_time)
        data["timeline"] = [
            {
                "id": e.id,
                "event_time": e.event_time.isoformat() if e.event_time else None,
                "event_type": e.event_type,
                "source": e.source,
                "description": e.description,
                "metadata": json.loads(e.metadata_json) if e.metadata_json else None,
            }
            for e in events
        ]
    return data


@router.get("")
def list_incidents(
    status: Optional[str] = None,
    risk_level: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator access required to view security incidents.")

    q = db.query(Incident)
    if status:
        q = q.filter(Incident.status == status)
    if risk_level:
        q = q.filter(Incident.risk_level == risk_level)
    rows = q.order_by(Incident.detected_at.desc()).all()
    return [_serialize_incident(inc, include_details=False) for inc in rows]


@router.get("/{incident_id}")
def get_incident_detail(
    incident_id: int,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return _serialize_incident(inc, include_details=True)


@router.post("/{incident_id}/investigate")
def investigate_incident(
    incident_id: int,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")

    result = run_autonomous_investigation(db, inc, actor_user_id=admin_user.id)
    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="INCIDENT_INVESTIGATED",
        resource_type="incident",
        resource_id=inc.incident_code,
        details=f"Autonomous investigation completed ({result['timeline_events']} timeline events, SHA-256={result['evidence_sha256'][:12]}...)",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    db.refresh(inc)
    return {
        "investigation": result,
        "incident": _serialize_incident(inc, include_details=True),
    }


@router.post("/from-alert/{alert_id}")
def create_and_investigate_from_alert(
    alert_id: int,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")

    if alert.incident_id:
        inc = db.query(Incident).filter(Incident.id == alert.incident_id).first()
    else:
        now = datetime.now(timezone.utc)
        inc = Incident(
            incident_code=f"INC-{int(now.timestamp())}-{alert.id}",
            network_id=alert.network_id,
            title=alert.title,
            incident_type=alert.category,
            affected_device_uid=alert.device_uid,
            affected_ip=alert.source_ip,
            risk_level=alert.severity if alert.severity in ("low", "medium", "high", "critical") else "medium",
            status="open",
            summary=alert.description,
            correlation_key=alert.source_ip or alert.device_uid,
            detected_at=alert.detected_at or now,
            is_demo=alert.is_demo,
        )
        db.add(inc)
        db.flush()
        alert.incident_id = inc.id
        db.commit()

    result = run_autonomous_investigation(db, inc, actor_user_id=admin_user.id)
    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="INCIDENT_CREATED_FROM_ALERT",
        resource_type="incident",
        resource_id=inc.incident_code,
        details=f"Initiated investigation from alert {alert.alert_code}",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    db.refresh(inc)
    return {
        "investigation": result,
        "incident": _serialize_incident(inc, include_details=True),
    }


@router.patch("/{incident_id}/status")
def update_incident_status(
    incident_id: int,
    payload: IncidentStatusUpdate,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    inc.status = payload.status
    if payload.status == "resolved":
        inc.resolved_at = datetime.now(timezone.utc)
        for al in inc.alerts:
            al.status = "resolved"
    db.commit()

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="INCIDENT_STATUS_UPDATED",
        resource_type="incident",
        resource_id=inc.incident_code,
        details=f"Updated incident status to {payload.status}",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {"id": inc.id, "status": inc.status}
