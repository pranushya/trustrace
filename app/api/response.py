from typing import Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.models import (
    Incident,
    Network,
    ResponseAction,
    ResponseRecommendation,
    User,
)
from app.security.auth import require_admin
from app.services.audit import record_audit_log

router = APIRouter(prefix="/api/response", tags=["Smart Response Center"])


class RecommendationDecisionRequest(BaseModel):
    decision: Literal["approved", "rejected", "completed"]
    notes: Optional[str] = Field(default=None, max_length=500)


@router.get("/recommendations")
def list_recommendations(
    status: Optional[str] = None,
    incident_id: Optional[int] = None,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    q = db.query(ResponseRecommendation).join(Incident, ResponseRecommendation.incident_id == Incident.id)
    if status:
        q = q.filter(ResponseRecommendation.status == status)
    if incident_id:
        q = q.filter(ResponseRecommendation.incident_id == incident_id)

    rows = q.order_by(ResponseRecommendation.created_at.desc()).all()
    networks = {n.id: n for n in db.query(Network).all()}
    actions = db.query(ResponseAction).order_by(ResponseAction.performed_at.desc()).all()
    actions_by_rec = {}
    for act in actions:
        actions_by_rec.setdefault(act.recommendation_id, []).append(
            {
                "id": act.id,
                "decision": act.decision,
                "notes": act.notes,
                "executed_on_control": act.executed_on_control,
                "performed_at": act.performed_at.isoformat() if act.performed_at else None,
            }
        )

    return [
        {
            "id": r.id,
            "incident_id": r.incident_id,
            "incident_code": r.incident.incident_code,
            "incident_title": r.incident.title,
            "affected_ip": r.incident.affected_ip,
            "title": r.title,
            "description": r.description,
            "action_type": r.action_type,
            "priority": r.priority,
            "requires_network_control": r.requires_network_control,
            "authorized_control_enabled": bool(
                networks.get(r.incident.network_id) and networks[r.incident.network_id].authorized_control_enabled
            ),
            "status": r.status,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "actions": actions_by_rec.get(r.id, []),
        }
        for r in rows
    ]


@router.post("/recommendations/{rec_id}/decide")
def decide_recommendation(
    rec_id: int,
    payload: RecommendationDecisionRequest,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    rec = db.query(ResponseRecommendation).filter(ResponseRecommendation.id == rec_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Recommendation not found.")

    inc = db.query(Incident).filter(Incident.id == rec.incident_id).first()
    net = db.query(Network).filter(Network.id == inc.network_id).first() if inc else None
    ctrl_enabled = bool(net and net.authorized_control_enabled)

    # Never claim automated network blocking succeeded when no control integration is connected
    executed_on_control = False
    if rec.requires_network_control and payload.decision == "approved" and not ctrl_enabled:
        executed_on_control = False

    rec.status = payload.decision
    action_row = ResponseAction(
        recommendation_id=rec.id,
        incident_id=rec.incident_id,
        performed_by_user_id=admin_user.id,
        decision=payload.decision,
        notes=payload.notes,
        executed_on_control=executed_on_control,
    )
    db.add(action_row)
    db.commit()

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="RESPONSE_DECISION",
        resource_type="response_recommendation",
        resource_id=str(rec.id),
        details=f"Marked '{rec.title}' as {payload.decision} (network_control_executed={executed_on_control})",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {
        "id": rec.id,
        "status": rec.status,
        "executed_on_control": executed_on_control,
        "message": (
            f"Recommendation marked as {payload.decision}. Note: No automated router/firewall integration is active; apply containment manually if needed."
            if rec.requires_network_control and not ctrl_enabled
            else f"Recommendation marked as {payload.decision}."
        ),
    }
