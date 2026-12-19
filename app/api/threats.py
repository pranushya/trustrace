from typing import Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.models import MLModelRun, SecurityAlert, User
from app.security.auth import get_current_user, require_admin
from app.services.audit import record_audit_log
from app.services.threat_engine import (
    ensure_ml_model_run_recorded,
    retrain_and_record_ml_model,
    run_rule_and_ml_detection,
)
from ml.prediction.predictor import get_model_metadata, predict_flows, reload_model_pipeline

router = APIRouter(prefix="/api/threats", tags=["Threat Detection & ML"])


class AlertStatusUpdate(BaseModel):
    status: Literal["open", "acknowledged", "resolved"]


class MLPredictFlowRequest(BaseModel):
    duration_ms: float = Field(default=120, ge=0)
    bytes_transferred: float = Field(default=1500, ge=0)
    packet_count: int = Field(default=12, ge=1)
    destination_port: int = Field(default=443, ge=1, le=65535)
    direction: Literal["inbound", "outbound", "internal"] = "outbound"
    status: str = Field(default="allowed", max_length=24)


class MLTrainRequest(BaseModel):
    contamination: float = Field(default=0.13, ge=0.01, le=0.45)


@router.get("/alerts")
def list_security_alerts(
    severity: Optional[str] = None,
    detection_method: Optional[str] = None,
    status: Optional[str] = None,
    category: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator access required to inspect threat alerts.")

    q = db.query(SecurityAlert)
    if severity:
        q = q.filter(SecurityAlert.severity == severity)
    if detection_method:
        q = q.filter(SecurityAlert.detection_method == detection_method)
    if status:
        q = q.filter(SecurityAlert.status == status)
    if category:
        q = q.filter(SecurityAlert.category == category)

    rows = q.order_by(SecurityAlert.detected_at.desc()).all()
    return [
        {
            "id": a.id,
            "alert_code": a.alert_code,
            "network_id": a.network_id,
            "device_uid": a.device_uid,
            "source_ip": a.source_ip,
            "destination_ip": a.destination_ip,
            "title": a.title,
            "description": a.description,
            "category": a.category,
            "severity": a.severity,
            "detection_method": a.detection_method,
            "anomaly_score": a.anomaly_score,
            "confidence": a.confidence,
            "status": a.status,
            "incident_id": a.incident_id,
            "is_demo": a.is_demo,
            "detected_at": a.detected_at.isoformat() if a.detected_at else None,
        }
        for a in rows
    ]


@router.post("/run-detection")
def trigger_detection_engine(
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    res = run_rule_and_ml_detection(db)
    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="THREAT_DETECTION_RUN",
        resource_type="security_alert",
        resource_id="rule_and_ml",
        details=(
            f"Executed rule-based + Isolation Forest detection: {res['new_alerts_created']} new alerts, "
            f"{res['correlated_incidents_created']} correlated cases."
        ),
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return res


@router.patch("/alerts/{alert_id}/status")
def update_alert_status(
    alert_id: int,
    payload: AlertStatusUpdate,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    alert.status = payload.status
    db.commit()
    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="ALERT_STATUS_UPDATED",
        resource_type="security_alert",
        resource_id=alert.alert_code,
        details=f"Set alert status to {payload.status}",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {"id": alert.id, "status": alert.status}


@router.get("/ml/status")
def get_ml_status(
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    run = ensure_ml_model_run_recorded(db)
    meta = get_model_metadata()
    history = (
        db.query(MLModelRun).order_by(MLModelRun.trained_at.desc()).limit(10).all()
    )
    return {
        "latest_run": {
            "id": run.id,
            "model_name": run.model_name,
            "dataset_name": run.dataset_name,
            "sample_count": run.sample_count,
            "feature_count": run.feature_count,
            "contamination": run.contamination,
            "precision_score": run.precision_score,
            "recall_score": run.recall_score,
            "f1_score": run.f1_score,
            "roc_auc": run.roc_auc,
            "false_positive_rate": run.false_positive_rate,
            "confusion_matrix": meta.get("confusion_matrix"),
            "features": meta.get("features", []),
            "evaluation_notes": run.evaluation_notes,
            "trained_at": run.trained_at.isoformat() if run.trained_at else None,
        },
        "history": [
            {
                "id": h.id,
                "model_name": h.model_name,
                "dataset_name": h.dataset_name,
                "precision_score": h.precision_score,
                "recall_score": h.recall_score,
                "f1_score": h.f1_score,
                "roc_auc": h.roc_auc,
                "false_positive_rate": h.false_positive_rate,
                "trained_at": h.trained_at.isoformat() if h.trained_at else None,
            }
            for h in history
        ],
    }


@router.post("/ml/train")
def train_ml_model(
    payload: MLTrainRequest,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    run = retrain_and_record_ml_model(db, contamination=payload.contamination)
    reload_model_pipeline()
    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="ML_MODEL_TRAINED",
        resource_type="ml_model_run",
        resource_id=str(run.id),
        details=f"Trained {run.model_name} (F1={run.f1_score}, FPR={run.false_positive_rate})",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {
        "id": run.id,
        "model_name": run.model_name,
        "precision_score": run.precision_score,
        "recall_score": run.recall_score,
        "f1_score": run.f1_score,
        "roc_auc": run.roc_auc,
        "false_positive_rate": run.false_positive_rate,
        "evaluation_notes": run.evaluation_notes,
    }


@router.post("/ml/predict")
def predict_single_flow(
    payload: MLPredictFlowRequest,
    admin_user: User = Depends(require_admin),
):
    res = predict_flows([payload.model_dump()])[0]
    return res
