import json
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.models import AuditLog, EvidenceRecord, Incident, User
from app.security.auth import require_admin
from app.services.audit import record_audit_log
from app.services.investigation_engine import compute_evidence_sha256

router = APIRouter(prefix="/api/evidence", tags=["Digital Evidence Vault"])


def _serialize_evidence(ev: EvidenceRecord, include_payload: bool = False) -> dict:
    device_details = json.loads(ev.device_details_json)
    data = {
        "id": ev.id,
        "evidence_code": ev.evidence_code,
        "incident_id": ev.incident_id,
        "incident_code": ev.incident.incident_code if ev.incident else None,
        "incident_title": ev.incident.title if ev.incident else None,
        "ip_address": ev.ip_address,
        "device_name": device_details.get("hostname"),
        "sha256_hash": ev.sha256_hash,
        "detection_timestamp": ev.detection_timestamp.isoformat() if ev.detection_timestamp else None,
        "created_at": ev.created_at.isoformat() if ev.created_at else None,
        "integrity_note": "SHA-256 digest is used strictly for evidence integrity verification (tamper detection), not encryption.",
    }
    if include_payload:
        data["device_details"] = device_details
        data["related_logs"] = json.loads(ev.related_logs_json)
        data["alert_info"] = json.loads(ev.alert_info_json)
        data["investigation_report"] = json.loads(ev.investigation_report_json)
    return data


@router.get("")
def list_evidence(
    incident_id: Optional[int] = None,
    search: Optional[str] = None,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    q = db.query(EvidenceRecord).join(Incident, EvidenceRecord.incident_id == Incident.id)
    if incident_id is not None:
        q = q.filter(EvidenceRecord.incident_id == incident_id)
    if search:
        term = f"%{search.strip()}%"
        q = q.filter(
            or_(
                EvidenceRecord.evidence_code.ilike(term),
                EvidenceRecord.ip_address.ilike(term),
                EvidenceRecord.sha256_hash.ilike(term),
                Incident.incident_code.ilike(term),
                Incident.title.ilike(term),
            )
        )
    rows = q.order_by(EvidenceRecord.created_at.desc()).all()
    return [_serialize_evidence(ev, include_payload=False) for ev in rows]


@router.get("/access-history")
def get_evidence_access_history(
    limit: int = 40,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(AuditLog)
        .filter(AuditLog.resource_type == "evidence")
        .order_by(AuditLog.created_at.desc())
        .limit(min(limit, 150))
        .all()
    )
    return [
        {
            "id": r.id,
            "actor_name": r.actor_name,
            "action": r.action,
            "resource_id": r.resource_id,
            "details": r.details,
            "ip_address": r.ip_address,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@router.get("/{evidence_id}")
def get_evidence_detail(
    evidence_id: int,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    ev = db.query(EvidenceRecord).filter(EvidenceRecord.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence record not found.")

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="EVIDENCE_VIEWED",
        resource_type="evidence",
        resource_id=ev.evidence_code,
        details=f"Inspected digital evidence bundle for {ev.incident.incident_code if ev.incident else ev.incident_id}",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return _serialize_evidence(ev, include_payload=True)


@router.post("/{evidence_id}/verify")
def verify_evidence_integrity(
    evidence_id: int,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    ev = db.query(EvidenceRecord).filter(EvidenceRecord.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence record not found.")

    bundle = {
        "incident_code": ev.incident.incident_code if ev.incident else "",
        "device_details": json.loads(ev.device_details_json),
        "ip_address": ev.ip_address,
        "detection_timestamp": ev.detection_timestamp.replace(tzinfo=None).isoformat()
        if ev.detection_timestamp and ev.detection_timestamp.tzinfo is None
        else (ev.detection_timestamp.isoformat() if ev.detection_timestamp else None),
        "related_logs": json.loads(ev.related_logs_json),
        "alert_info": json.loads(ev.alert_info_json),
        "investigation_report": json.loads(ev.investigation_report_json),
    }

    # Check both UTC-aware and naive timestamp representation because SQLite strips tzinfo on reload
    computed_primary = compute_evidence_sha256(bundle)
    verified = computed_primary == ev.sha256_hash
    if not verified and ev.detection_timestamp and ev.detection_timestamp.tzinfo is None:
        from datetime import timezone
        bundle_utc = dict(bundle)
        bundle_utc["detection_timestamp"] = ev.detection_timestamp.replace(tzinfo=timezone.utc).isoformat()
        computed_utc = compute_evidence_sha256(bundle_utc)
        if computed_utc == ev.sha256_hash:
            computed_primary = computed_utc
            verified = True

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="EVIDENCE_VERIFIED",
        resource_type="evidence",
        resource_id=ev.evidence_code,
        details=f"SHA-256 integrity verification result: {'MATCHED' if verified else 'MISMATCH'}",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )

    return {
        "evidence_code": ev.evidence_code,
        "integrity_verified": verified,
        "stored_sha256": ev.sha256_hash,
        "computed_sha256": computed_primary,
        "explanation": (
            "SHA-256 digest matches the stored record, confirming the evidence payload has not been altered since creation. "
            "(Note: SHA-256 verifies integrity; it is not encryption.)"
            if verified
            else "WARNING: Computed SHA-256 digest does not match the stored hash. Evidence may have been modified."
        ),
    }


@router.get("/{evidence_id}/download")
def download_evidence_bundle(
    evidence_id: int,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    ev = db.query(EvidenceRecord).filter(EvidenceRecord.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence record not found.")

    payload = _serialize_evidence(ev, include_payload=True)
    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="EVIDENCE_DOWNLOADED",
        resource_type="evidence",
        resource_id=ev.evidence_code,
        details=f"Exported evidence package {ev.evidence_code}.json",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )

    content = json.dumps(payload, indent=2, default=str)
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{ev.evidence_code}.json"'},
    )
