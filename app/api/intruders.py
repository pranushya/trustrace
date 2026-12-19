from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.models import (
    DetectedDevice,
    Network,
    NetworkLog,
    SecurityAlert,
    TrustedDevice,
    User,
)
from app.security.auth import get_current_user, require_admin
from app.services.audit import record_audit_log

router = APIRouter(prefix="/api", tags=["Intruder Detection & Topology"])


class ApproveDeviceRequest(BaseModel):
    name: Optional[str] = Field(default=None, max_length=128)
    device_type: str = Field(default="laptop", max_length=32)
    assigned_employee_id: Optional[int] = None


class MarkSuspiciousRequest(BaseModel):
    notes: Optional[str] = Field(default=None, max_length=500)


def _serialize_detected(d: DetectedDevice, network: Optional[Network] = None) -> dict:
    return {
        "id": d.id,
        "network_id": d.network_id,
        "trusted_device_id": d.trusted_device_id,
        "device_uid": d.device_uid,
        "hostname": d.hostname,
        "device_type": d.device_type,
        "ip_address": d.ip_address,
        "mac_address": d.mac_address,
        "vendor": d.vendor,
        "classification": d.classification,
        "notes": d.notes,
        "is_online": d.is_online,
        "first_seen_at": d.first_seen_at.isoformat() if d.first_seen_at else None,
        "last_seen_at": d.last_seen_at.isoformat() if d.last_seen_at else None,
        "is_demo": d.is_demo,
        "authorized_control_enabled": bool(network.authorized_control_enabled) if network else False,
    }


@router.get("/intruders/devices")
def list_detected_devices(
    classification: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator access required for intruder inspection.")

    q = db.query(DetectedDevice)
    if classification:
        q = q.filter(DetectedDevice.classification == classification)

    networks = {n.id: n for n in db.query(Network).all()}
    rows = q.order_by(DetectedDevice.last_seen_at.desc()).all()
    return [_serialize_detected(d, networks.get(d.network_id)) for d in rows]


@router.post("/intruders/scan")
def run_discovery_comparison(
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """
    Compare network log source/internal IPs against trusted_devices.
    Unmatched internal IPs are registered as 'unknown' (not automatically accused as attackers)
    and generate an informational/warning unfamiliar-device alert if none is open.
    """
    networks = {n.id: n for n in db.query(Network).all()}
    trusted = db.query(TrustedDevice).all()
    trusted_by_ip = {t.ip_address: t for t in trusted}
    trusted_by_mac = {t.mac_address.upper(): t for t in trusted if t.mac_address}

    logs = db.query(NetworkLog).all()
    newly_discovered = 0
    alerts_created = 0
    now = datetime.now(timezone.utc)

    # Check internal source IPs from logs
    seen_ips = set()
    for log in logs:
        ip = log.source_ip
        if not ip or ip in seen_ips:
            continue
        # Focus on private subnet hosts
        if not (ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172.")):
            continue
        seen_ips.add(ip)

        existing = db.query(DetectedDevice).filter(DetectedDevice.ip_address == ip).first()
        matched_trusted = trusted_by_ip.get(ip)

        if existing:
            if matched_trusted and existing.trusted_device_id is None:
                existing.trusted_device_id = matched_trusted.id
                existing.classification = "trusted" if matched_trusted.is_trusted else "suspicious"
            continue

        uid = matched_trusted.device_uid if matched_trusted else f"UNK-{ip.replace('.', '-')}"
        classification = "trusted" if (matched_trusted and matched_trusted.is_trusted) else "unknown"

        dev = DetectedDevice(
            network_id=log.network_id,
            trusted_device_id=matched_trusted.id if matched_trusted else None,
            device_uid=uid,
            hostname=matched_trusted.name if matched_trusted else f"host-{ip.split('.')[-1]}",
            device_type=matched_trusted.device_type if matched_trusted else "unknown",
            ip_address=ip,
            mac_address=matched_trusted.mac_address if matched_trusted else None,
            vendor="Registered Asset" if matched_trusted else "Unverified Vendor",
            classification=classification,
            notes="Matched to trusted registry." if matched_trusted else "Discovered in logs; not in trusted registry. Verify owner.",
            is_online=True,
            first_seen_at=now,
            last_seen_at=now,
            is_demo=log.is_demo,
        )
        db.add(dev)
        db.flush()
        newly_discovered += 1

        if classification == "unknown":
            open_alert = (
                db.query(SecurityAlert)
                .filter(SecurityAlert.source_ip == ip, SecurityAlert.category == "unknown_device", SecurityAlert.status == "open")
                .first()
            )
            if not open_alert:
                code = f"ALT-UNK-{int(now.timestamp())}-{dev.id}"
                db.add(
                    SecurityAlert(
                        alert_code=code,
                        network_id=log.network_id,
                        device_uid=dev.device_uid,
                        source_ip=ip,
                        destination_ip=networks[log.network_id].gateway_ip if log.network_id in networks else None,
                        title=f"Unfamiliar Device Observed ({ip})",
                        description=(
                            f"Host {ip} appeared in network telemetry without a matching trusted device entry. "
                            "Verify whether this belongs to an employee or guest before taking action."
                        ),
                        category="unknown_device",
                        severity="medium",
                        detection_method="inventory_check",
                        confidence=0.88,
                        status="open",
                        is_demo=log.is_demo,
                        detected_at=now,
                    )
                )
                alerts_created += 1

    # Also ensure existing detected devices without trusted match respect MAC match
    for det in db.query(DetectedDevice).filter(DetectedDevice.classification == "unknown").all():
        if det.mac_address and det.mac_address.upper() in trusted_by_mac:
            t = trusted_by_mac[det.mac_address.upper()]
            det.trusted_device_id = t.id
            det.classification = "trusted" if t.is_trusted else "suspicious"

    db.commit()

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="INTRUDER_DISCOVERY_SCAN",
        resource_type="detected_device",
        resource_id="network_scan",
        details=f"Compared telemetry against trusted registry: {newly_discovered} new, {alerts_created} alerts.",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {
        "newly_discovered": newly_discovered,
        "alerts_created": alerts_created,
        "total_detected": db.query(DetectedDevice).count(),
    }


@router.post("/intruders/devices/{device_id}/approve")
def approve_detected_device(
    device_id: int,
    payload: ApproveDeviceRequest,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    det = db.query(DetectedDevice).filter(DetectedDevice.id == device_id).first()
    if not det:
        raise HTTPException(status_code=404, detail="Detected device not found.")

    net = db.query(Network).filter(Network.id == det.network_id).first()
    if not net:
        raise HTTPException(status_code=404, detail="Parent network not found.")

    trusted = db.query(TrustedDevice).filter(TrustedDevice.ip_address == det.ip_address).first()
    if not trusted:
        new_uid = det.device_uid if not det.device_uid.startswith("UNK-") else f"DEV-APR-{det.id:03d}"
        trusted = TrustedDevice(
            business_id=net.business_id,
            network_id=net.id,
            device_uid=new_uid,
            name=payload.name or det.hostname or f"Approved Device {det.ip_address}",
            device_type=payload.device_type or det.device_type or "laptop",
            ip_address=det.ip_address,
            mac_address=det.mac_address,
            assigned_employee_id=payload.assigned_employee_id,
            status="trusted",
            is_trusted=True,
            is_online=det.is_online,
            last_seen_at=det.last_seen_at,
            is_demo=det.is_demo,
        )
        db.add(trusted)
        db.flush()
    else:
        trusted.is_trusted = True
        trusted.status = "trusted"
        if payload.name:
            trusted.name = payload.name

    det.trusted_device_id = trusted.id
    det.classification = "trusted"
    det.notes = f"Approved and verified by {admin_user.full_name}."

    # Resolve open unknown_device alerts for this IP
    open_unknown_alerts = (
        db.query(SecurityAlert)
        .filter(
            or_(SecurityAlert.source_ip == det.ip_address, SecurityAlert.device_uid == det.device_uid),
            SecurityAlert.category == "unknown_device",
            SecurityAlert.status == "open",
        )
        .all()
    )
    for a in open_unknown_alerts:
        a.status = "resolved"

    db.commit()

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="DEVICE_APPROVED",
        resource_type="detected_device",
        resource_id=det.device_uid,
        details=f"Verified and added {det.ip_address} to trusted device registry.",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {"message": f"Device {det.ip_address} approved as trusted.", "trusted_device_id": trusted.id}


@router.post("/intruders/devices/{device_id}/mark-suspicious")
def mark_device_suspicious(
    device_id: int,
    payload: MarkSuspiciousRequest,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    det = db.query(DetectedDevice).filter(DetectedDevice.id == device_id).first()
    if not det:
        raise HTTPException(status_code=404, detail="Detected device not found.")

    det.classification = "suspicious"
    if payload.notes:
        det.notes = payload.notes

    if det.trusted_device_id:
        td = db.query(TrustedDevice).filter(TrustedDevice.id == det.trusted_device_id).first()
        if td:
            td.is_trusted = False
            td.status = "untrusted"

    existing_alert = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.source_ip == det.ip_address, SecurityAlert.status == "open")
        .first()
    )
    if not existing_alert:
        now = datetime.now(timezone.utc)
        db.add(
            SecurityAlert(
                alert_code=f"ALT-SUSP-{det.id}-{int(now.timestamp())}",
                network_id=det.network_id,
                device_uid=det.device_uid,
                source_ip=det.ip_address,
                title=f"Device Marked Suspicious ({det.ip_address})",
                description=payload.notes or f"Administrator flagged {det.hostname or det.ip_address} for further investigation.",
                category="suspicious_device",
                severity="high",
                detection_method="admin_review",
                confidence=0.95,
                status="open",
                is_demo=det.is_demo,
                detected_at=now,
            )
        )

    db.commit()

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="DEVICE_MARKED_SUSPICIOUS",
        resource_type="detected_device",
        resource_id=det.device_uid,
        details=f"Flagged {det.ip_address} as suspicious.",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {"message": f"Device {det.ip_address} flagged as suspicious."}


@router.post("/intruders/devices/{device_id}/block")
def block_device(
    device_id: int,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    det = db.query(DetectedDevice).filter(DetectedDevice.id == device_id).first()
    if not det:
        raise HTTPException(status_code=404, detail="Detected device not found.")

    net = db.query(Network).filter(Network.id == det.network_id).first()
    if not net or not net.authorized_control_enabled:
        raise HTTPException(
            status_code=400,
            detail=(
                "Device blocking is disabled: no authorized router or firewall control integration "
                "is configured for this network. Use Smart Response Center recommendations for manual isolation."
            ),
        )

    det.classification = "blocked"
    det.is_online = False
    db.commit()

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="DEVICE_BLOCKED",
        resource_type="detected_device",
        resource_id=det.device_uid,
        details=f"Blocked {det.ip_address} via authorized network controller.",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {"message": f"Device {det.ip_address} blocked via authorized control."}


@router.get("/topology")
def get_network_shadow_map(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Build a database-driven network topology for React Flow using registered networks,
    trusted devices, detected devices, recent logs, and open security alerts.
    """
    network = db.query(Network).order_by(Network.id.asc()).first()
    if not network:
        return {"network": None, "nodes": [], "edges": []}

    trusted = db.query(TrustedDevice).filter(TrustedDevice.network_id == network.id).all()
    detected = db.query(DetectedDevice).filter(DetectedDevice.network_id == network.id).all()
    open_alerts = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.network_id == network.id, SecurityAlert.status.in_(["open", "acknowledged"]))
        .all()
    )
    recent_logs = (
        db.query(NetworkLog)
        .filter(NetworkLog.network_id == network.id)
        .order_by(NetworkLog.timestamp.desc())
        .limit(120)
        .all()
    )

    alert_count_by_ip = {}
    for al in open_alerts:
        if al.source_ip:
            alert_count_by_ip[al.source_ip] = alert_count_by_ip.get(al.source_ip, 0) + 1

    # Merge trusted and detected by IP so every asset gets a unified state
    device_map = {}
    for td in trusted:
        emp_name = td.assigned_employee.user.full_name if td.assigned_employee and td.assigned_employee.user else None
        device_map[td.ip_address] = {
            "id": td.device_uid,
            "name": td.name,
            "device_type": td.device_type,
            "ip_address": td.ip_address,
            "mac_address": td.mac_address,
            "assigned_employee": emp_name,
            "is_trusted": td.is_trusted,
            "is_online": td.is_online,
            "classification": "trusted" if td.is_trusted else "suspicious",
            "last_seen_at": td.last_seen_at.isoformat() if td.last_seen_at else None,
            "alert_count": alert_count_by_ip.get(td.ip_address, 0),
            "is_demo": td.is_demo,
        }

    for det in detected:
        if det.ip_address in device_map:
            entry = device_map[det.ip_address]
            if det.classification in ("unknown", "suspicious", "blocked"):
                entry["classification"] = det.classification
            entry["alert_count"] = max(entry["alert_count"], alert_count_by_ip.get(det.ip_address, 0))
            continue

        # Employees only see trusted devices + general topology summary (no raw intruder detail leak if restricted)
        if current_user.role != "admin":
            continue

        device_map[det.ip_address] = {
            "id": det.device_uid,
            "name": det.hostname or det.ip_address,
            "device_type": det.device_type or "unknown",
            "ip_address": det.ip_address,
            "mac_address": det.mac_address,
            "assigned_employee": None,
            "is_trusted": False,
            "is_online": det.is_online,
            "classification": det.classification,
            "last_seen_at": det.last_seen_at.isoformat() if det.last_seen_at else None,
            "alert_count": alert_count_by_ip.get(det.ip_address, 0),
            "is_demo": det.is_demo,
            "notes": det.notes,
        }

    # Layout nodes cleanly: router at top center, servers in middle row, endpoints & unknowns below
    routers = [d for d in device_map.values() if d["device_type"] == "router"]
    servers = [d for d in device_map.values() if d["device_type"] == "server"]
    trusted_endpoints = [
        d for d in device_map.values()
        if d["device_type"] not in ("router", "server") and d["classification"] == "trusted"
    ]
    unfamiliar = [
        d for d in device_map.values()
        if d["device_type"] not in ("router", "server") and d["classification"] != "trusted"
    ]

    nodes = []
    router_node_id = routers[0]["id"] if routers else "GATEWAY-CORE"

    if routers:
        r = routers[0]
        nodes.append(
            {
                "id": r["id"],
                "type": "shadowNode",
                "position": {"x": 420, "y": 40},
                "data": r,
            }
        )
    else:
        nodes.append(
            {
                "id": router_node_id,
                "type": "shadowNode",
                "position": {"x": 420, "y": 40},
                "data": {
                    "id": router_node_id,
                    "name": network.router_model or "Gateway Router",
                    "device_type": "router",
                    "ip_address": network.gateway_ip,
                    "mac_address": network.router_mac,
                    "classification": "trusted",
                    "is_online": True,
                    "alert_count": 0,
                },
            }
        )

    for idx, srv in enumerate(servers):
        nodes.append(
            {
                "id": srv["id"],
                "type": "shadowNode",
                "position": {"x": 200 + idx * 240, "y": 200},
                "data": srv,
            }
        )

    for idx, dev in enumerate(trusted_endpoints):
        col = idx % 4
        row = idx // 4
        nodes.append(
            {
                "id": dev["id"],
                "type": "shadowNode",
                "position": {"x": 60 + col * 240, "y": 360 + row * 150},
                "data": dev,
            }
        )

    for idx, unk in enumerate(unfamiliar):
        nodes.append(
            {
                "id": unk["id"],
                "type": "shadowNode",
                "position": {"x": 760 + (idx % 2) * 230, "y": 200 + (idx // 2) * 160},
                "data": unk,
            }
        )

    # Check if any external suspicious destination exists in logs
    suspicious_external_ips = sorted(
        {
            log.destination_ip
            for log in recent_logs
            if log.direction == "outbound" and log.status in ("flagged", "rejected", "failed")
        }
    )
    if current_user.role == "admin":
        for idx, ext_ip in enumerate(suspicious_external_ips[:3]):
            ext_id = f"EXT-{ext_ip.replace('.', '-')}"
            nodes.append(
                {
                    "id": ext_id,
                    "type": "shadowNode",
                    "position": {"x": 760 + idx * 210, "y": 40},
                    "data": {
                        "id": ext_id,
                        "name": f"External Host ({ext_ip})",
                        "device_type": "external",
                        "ip_address": ext_ip,
                        "mac_address": None,
                        "classification": "suspicious",
                        "is_online": True,
                        "alert_count": 1,
                        "is_demo": True,
                    },
                }
            )

    # Build edges: baseline LAN links to router + observed log communication links
    node_by_ip = {n["data"]["ip_address"]: n["id"] for n in nodes if n["data"].get("ip_address")}
    edge_map = {}

    for dev in device_map.values():
        if dev["id"] == router_node_id:
            continue
        is_suspicious_link = dev["classification"] in ("unknown", "suspicious")
        eid = f"lan-{router_node_id}-{dev['id']}"
        edge_map[eid] = {
            "id": eid,
            "source": router_node_id,
            "target": dev["id"],
            "label": "Unverified Link" if is_suspicious_link else "LAN",
            "suspicious": is_suspicious_link,
            "offline": not dev["is_online"],
        }

    for log in recent_logs:
        src_id = node_by_ip.get(log.source_ip)
        dst_id = node_by_ip.get(log.destination_ip)
        if not src_id or not dst_id or src_id == dst_id:
            continue
        is_susp = log.status in ("flagged", "failed", "rejected") or log.activity_type in (
            "port_probe",
            "auth_failure",
            "unusual_outbound",
        )
        eid = f"flow-{src_id}-{dst_id}"
        if eid not in edge_map or is_susp:
            edge_map[eid] = {
                "id": eid,
                "source": src_id,
                "target": dst_id,
                "label": f"{log.activity_type} ({log.protocol}/{log.destination_port or '*'})",
                "suspicious": is_susp,
                "offline": False,
            }

    return {
        "network": {
            "id": network.id,
            "name": network.name,
            "ip_range": network.ip_range,
            "gateway_ip": network.gateway_ip,
            "is_demo": network.is_demo,
        },
        "nodes": nodes,
        "edges": list(edge_map.values()),
    }
