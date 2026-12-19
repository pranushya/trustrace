import json
from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.models import Employee, Network, NetworkLog, TrustedDevice, User
from app.schemas.network import NetworkLogCreate, NetworkLogOut, RawLogImportRequest
from app.security.auth import get_current_user, require_admin
from app.services.audit import record_audit_log

router = APIRouter(prefix="/api/monitoring", tags=["Network Monitoring"])


@router.get("/logs", response_model=List[NetworkLogOut])
def list_network_logs(
    device_uid: Optional[str] = None,
    activity_type: Optional[str] = None,
    direction: Optional[str] = None,
    log_source: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 100,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(NetworkLog)

    if current_user.role != "admin":
        emp = db.query(Employee).filter(Employee.user_id == current_user.id).first()
        if not emp:
            return []
        assigned = db.query(TrustedDevice).filter(TrustedDevice.assigned_employee_id == emp.id).all()
        uids = [d.device_uid for d in assigned]
        ips = [d.ip_address for d in assigned]
        if not uids and not ips:
            return []
        q = q.filter(or_(NetworkLog.device_uid.in_(uids), NetworkLog.source_ip.in_(ips)))

    if device_uid:
        q = q.filter(NetworkLog.device_uid == device_uid)
    if activity_type:
        q = q.filter(NetworkLog.activity_type == activity_type)
    if direction:
        q = q.filter(NetworkLog.direction == direction)
    if log_source:
        q = q.filter(NetworkLog.log_source == log_source)
    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from)
            q = q.filter(NetworkLog.timestamp >= dt_from)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date_from ISO format.")
    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to)
            q = q.filter(NetworkLog.timestamp <= dt_to)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date_to ISO format.")
    if search:
        term = f"%{search.strip()}%"
        q = q.filter(
            or_(
                NetworkLog.source_ip.ilike(term),
                NetworkLog.destination_ip.ilike(term),
                NetworkLog.activity_type.ilike(term),
                NetworkLog.protocol.ilike(term),
                NetworkLog.device_uid.ilike(term),
            )
        )

    return q.order_by(NetworkLog.timestamp.desc()).limit(min(limit, 500)).all()


@router.get("/summary")
def get_monitoring_summary(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(NetworkLog)
    if current_user.role != "admin":
        emp = db.query(Employee).filter(Employee.user_id == current_user.id).first()
        assigned = db.query(TrustedDevice).filter(TrustedDevice.assigned_employee_id == emp.id).all() if emp else []
        uids = [d.device_uid for d in assigned]
        q = q.filter(NetworkLog.device_uid.in_(uids)) if uids else q.filter(NetworkLog.id == -1)

    total_logs = q.count()
    inbound_count = q.filter(NetworkLog.direction == "inbound").count()
    outbound_count = q.filter(NetworkLog.direction == "outbound").count()
    internal_count = q.filter(NetworkLog.direction == "internal").count()
    flagged_count = q.filter(NetworkLog.status.in_(["flagged", "failed", "rejected", "blocked"])).count()
    demo_count = q.filter(NetworkLog.is_demo.is_(True)).count()

    activity_rows = (
        q.with_entities(NetworkLog.activity_type, func.count(NetworkLog.id))
        .group_by(NetworkLog.activity_type)
        .all()
    )
    protocol_rows = (
        q.with_entities(NetworkLog.protocol, func.count(NetworkLog.id))
        .group_by(NetworkLog.protocol)
        .all()
    )

    primary_net = db.query(Network).order_by(Network.id.asc()).first()
    return {
        "monitoring_mode": primary_net.monitoring_mode if primary_net else "demo_imported",
        "total_logs": total_logs,
        "demo_logs": demo_count,
        "imported_logs": total_logs - demo_count,
        "directions": {
            "inbound": inbound_count,
            "outbound": outbound_count,
            "internal": internal_count,
        },
        "flagged_or_failed": flagged_count,
        "by_activity": [{"activity_type": a, "count": c} for a, c in activity_rows],
        "by_protocol": [{"protocol": p, "count": c} for p, c in protocol_rows],
    }


@router.post("/logs", response_model=NetworkLogOut, status_code=status.HTTP_201_CREATED)
def ingest_single_log(
    payload: NetworkLogCreate,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    net = db.query(Network).filter(Network.id == payload.network_id).first()
    if not net:
        raise HTTPException(status_code=404, detail="Network not found.")

    entry = NetworkLog(
        network_id=payload.network_id,
        device_uid=payload.device_uid,
        source_ip=payload.source_ip.strip(),
        destination_ip=payload.destination_ip.strip(),
        source_port=payload.source_port,
        destination_port=payload.destination_port,
        protocol=payload.protocol.upper(),
        direction=payload.direction,
        activity_type=payload.activity_type.strip(),
        bytes_transferred=payload.bytes_transferred,
        packet_count=payload.packet_count,
        duration_ms=payload.duration_ms,
        status=payload.status,
        log_source=payload.log_source,
        is_demo=False,
        timestamp=datetime.now(timezone.utc),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="NETWORK_LOG_INGESTED",
        resource_type="network_log",
        resource_id=str(entry.id),
        details=f"Ingested {entry.log_source} event {entry.source_ip} -> {entry.destination_ip}:{entry.destination_port}",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return entry


@router.post("/import-logs")
def import_external_logs(
    payload: RawLogImportRequest,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """
    Ingestion adapter for external network telemetry:
    - zeek_conn_tsv: tab/space separated rows (ts, src_ip, src_port, dst_ip, dst_port, proto, service, duration, orig_bytes, conn_state)
    - firewall_json: JSON array of connection objects
    """
    net = db.query(Network).filter(Network.id == payload.network_id).first()
    if not net:
        raise HTTPException(status_code=404, detail="Network not found.")

    imported = []
    if payload.source_format == "firewall_json":
        try:
            records = json.loads(payload.raw_content)
            if not isinstance(records, list):
                raise ValueError("Expected a JSON array of log objects.")
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid firewall JSON payload: {exc}")

        for item in records[:200]:
            src = str(item.get("source_ip", "")).strip()
            dst = str(item.get("destination_ip", "")).strip()
            if not src or not dst:
                continue
            imported.append(
                NetworkLog(
                    network_id=net.id,
                    device_uid=item.get("device_uid"),
                    source_ip=src,
                    destination_ip=dst,
                    source_port=item.get("source_port"),
                    destination_port=item.get("destination_port"),
                    protocol=str(item.get("protocol", "TCP")).upper(),
                    direction=item.get("direction", "outbound"),
                    activity_type=item.get("activity_type", "firewall_event"),
                    bytes_transferred=int(item.get("bytes_transferred", 0)),
                    packet_count=int(item.get("packet_count", 1)),
                    duration_ms=int(item.get("duration_ms", 10)),
                    status=item.get("status", "allowed"),
                    log_source="imported_firewall",
                    is_demo=False,
                    timestamp=datetime.now(timezone.utc),
                )
            )
    else:
        # Zeek conn.log style lines
        for line in payload.raw_content.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("#"):
                continue
            parts = clean.split("\t") if "\t" in clean else clean.split()
            if len(parts) < 5:
                continue
            src_ip = parts[0]
            src_port = int(parts[1]) if parts[1].isdigit() else None
            dst_ip = parts[2]
            dst_port = int(parts[3]) if parts[3].isdigit() else None
            proto = parts[4].upper()
            activity = parts[5] if len(parts) > 5 else "zeek_conn"
            bytes_tx = int(parts[6]) if len(parts) > 6 and parts[6].isdigit() else 512
            state = parts[7] if len(parts) > 7 else "allowed"
            direction = "internal" if dst_ip.startswith("192.168.") or dst_ip.startswith("10.") else "outbound"
            imported.append(
                NetworkLog(
                    network_id=net.id,
                    source_ip=src_ip,
                    destination_ip=dst_ip,
                    source_port=src_port,
                    destination_port=dst_port,
                    protocol=proto,
                    direction=direction,
                    activity_type=activity,
                    bytes_transferred=bytes_tx,
                    packet_count=max(1, bytes_tx // 128),
                    duration_ms=25,
                    status="rejected" if state in ("REJ", "S0", "RSTO") else "allowed",
                    log_source="imported_zeek",
                    is_demo=False,
                    timestamp=datetime.now(timezone.utc),
                )
            )

    if not imported:
        raise HTTPException(status_code=400, detail="No valid log records parsed from input.")

    db.add_all(imported)
    db.commit()

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="LOGS_IMPORTED",
        resource_type="network_log",
        resource_id=str(net.id),
        details=f"Imported {len(imported)} records via {payload.source_format}",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {"imported_count": len(imported), "source_format": payload.source_format}
