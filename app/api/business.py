from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.models import Business, Employee, Network, TrustedDevice, User
from app.schemas.network import (
    BusinessCreate,
    BusinessOut,
    NetworkCreate,
    NetworkOut,
    TrustedDeviceCreate,
    TrustedDeviceOut,
    TrustedDeviceUpdate,
)
from app.security.auth import get_current_user, require_admin
from app.services.audit import record_audit_log

router = APIRouter(prefix="/api/business", tags=["Business & Trusted Devices"])


def _device_to_out(d: TrustedDevice) -> TrustedDeviceOut:
    emp_name = d.assigned_employee.user.full_name if d.assigned_employee and d.assigned_employee.user else None
    emp_code = d.assigned_employee.employee_code if d.assigned_employee else None
    return TrustedDeviceOut(
        id=d.id,
        business_id=d.business_id,
        network_id=d.network_id,
        device_uid=d.device_uid,
        name=d.name,
        device_type=d.device_type,
        ip_address=d.ip_address,
        mac_address=d.mac_address,
        assigned_employee_id=d.assigned_employee_id,
        assigned_employee_name=emp_name,
        assigned_employee_code=emp_code,
        status=d.status,
        is_trusted=d.is_trusted,
        is_online=d.is_online,
        last_seen_at=d.last_seen_at,
        is_demo=d.is_demo,
        created_at=d.created_at,
    )


@router.get("/overview")
def get_business_overview(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    businesses = db.query(Business).order_by(Business.id.asc()).all()
    networks = db.query(Network).order_by(Network.id.asc()).all()

    device_query = db.query(TrustedDevice).order_by(TrustedDevice.id.asc())
    if current_user.role != "admin":
        emp = db.query(Employee).filter(Employee.user_id == current_user.id).first()
        if emp:
            device_query = device_query.filter(TrustedDevice.assigned_employee_id == emp.id)
        else:
            device_query = device_query.filter(TrustedDevice.id == -1)

    devices = device_query.all()
    return {
        "businesses": [BusinessOut.model_validate(b) for b in businesses],
        "networks": [NetworkOut.model_validate(n) for n in networks],
        "trusted_devices": [_device_to_out(d) for d in devices],
    }


@router.post("", response_model=BusinessOut, status_code=status.HTTP_201_CREATED)
def create_business(
    payload: BusinessCreate,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    code = payload.business_code.strip().upper()
    if db.query(Business).filter(Business.business_code == code).first():
        raise HTTPException(status_code=409, detail="Business ID already exists.")

    biz = Business(
        business_code=code,
        name=payload.name.strip(),
        industry=payload.industry.strip(),
        contact_email=payload.contact_email,
        is_demo=False,
    )
    db.add(biz)
    db.commit()
    db.refresh(biz)

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="BUSINESS_REGISTERED",
        resource_type="business",
        resource_id=biz.business_code,
        details=f"Registered business {biz.name}",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return biz


@router.post("/networks", response_model=NetworkOut, status_code=status.HTTP_201_CREATED)
def create_network(
    payload: NetworkCreate,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    biz = db.query(Business).filter(Business.id == payload.business_id).first()
    if not biz:
        raise HTTPException(status_code=404, detail="Business not found.")

    net = Network(
        business_id=biz.id,
        name=payload.name.strip(),
        ip_range=payload.ip_range.strip(),
        gateway_ip=payload.gateway_ip.strip(),
        router_model=payload.router_model,
        router_mac=payload.router_mac,
        dns_server=payload.dns_server,
        monitoring_mode=payload.monitoring_mode,
        authorized_control_enabled=False,
        is_demo=False,
    )
    db.add(net)
    db.commit()
    db.refresh(net)

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="NETWORK_REGISTERED",
        resource_type="network",
        resource_id=str(net.id),
        details=f"Registered network {net.name} ({net.ip_range})",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return net


@router.get("/devices", response_model=List[TrustedDeviceOut])
def list_devices(
    network_id: Optional[int] = None,
    trusted_only: Optional[bool] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(TrustedDevice)
    if network_id is not None:
        q = q.filter(TrustedDevice.network_id == network_id)
    if trusted_only is not None:
        q = q.filter(TrustedDevice.is_trusted.is_(trusted_only))
    if current_user.role != "admin":
        emp = db.query(Employee).filter(Employee.user_id == current_user.id).first()
        if not emp:
            return []
        q = q.filter(TrustedDevice.assigned_employee_id == emp.id)
    return [_device_to_out(d) for d in q.order_by(TrustedDevice.id.asc()).all()]


@router.post("/devices", response_model=TrustedDeviceOut, status_code=status.HTTP_201_CREATED)
def register_device(
    payload: TrustedDeviceCreate,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    uid = payload.device_uid.strip().upper()
    if db.query(TrustedDevice).filter(TrustedDevice.device_uid == uid).first():
        raise HTTPException(status_code=409, detail="Device ID already registered.")

    net = db.query(Network).filter(Network.id == payload.network_id).first()
    if not net:
        raise HTTPException(status_code=404, detail="Target network not found.")

    device = TrustedDevice(
        business_id=payload.business_id,
        network_id=payload.network_id,
        device_uid=uid,
        name=payload.name.strip(),
        device_type=payload.device_type,
        ip_address=payload.ip_address.strip(),
        mac_address=payload.mac_address.strip().upper() if payload.mac_address else None,
        assigned_employee_id=payload.assigned_employee_id,
        status="trusted" if payload.is_trusted else "untrusted",
        is_trusted=payload.is_trusted,
        is_online=payload.is_online,
        last_seen_at=datetime.now(timezone.utc) if payload.is_online else None,
        is_demo=False,
    )
    db.add(device)
    db.commit()
    db.refresh(device)

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="DEVICE_REGISTERED",
        resource_type="trusted_device",
        resource_id=device.device_uid,
        details=f"Registered {device.name} ({device.ip_address}) as {'trusted' if device.is_trusted else 'untrusted'}",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return _device_to_out(device)


@router.patch("/devices/{device_id}", response_model=TrustedDeviceOut)
def update_device(
    device_id: int,
    payload: TrustedDeviceUpdate,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    device = db.query(TrustedDevice).filter(TrustedDevice.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found.")

    data = payload.model_dump(exclude_unset=True)
    for k, v in data.items():
        if k == "mac_address" and v:
            v = v.strip().upper()
        setattr(device, k, v)
    if "is_trusted" in data and "status" not in data:
        device.status = "trusted" if data["is_trusted"] else "untrusted"

    db.commit()
    db.refresh(device)

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="DEVICE_UPDATED",
        resource_type="trusted_device",
        resource_id=device.device_uid,
        details=f"Updated device status={device.status}, trusted={device.is_trusted}",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return _device_to_out(device)


@router.delete("/devices/{device_id}")
def delete_device(
    device_id: int,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    device = db.query(TrustedDevice).filter(TrustedDevice.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found.")
    uid = device.device_uid
    db.delete(device)
    db.commit()

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="DEVICE_DELETED",
        resource_type="trusted_device",
        resource_id=uid,
        details=f"Removed device {uid} from inventory",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {"message": f"Device {uid} removed."}
