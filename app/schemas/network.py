from datetime import datetime
from typing import List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


class BusinessCreate(BaseModel):
    business_code: str = Field(..., min_length=3, max_length=32)
    name: str = Field(..., min_length=2, max_length=128)
    industry: str = Field(default="Small Business", max_length=64)
    contact_email: Optional[str] = Field(default=None, max_length=128)


class BusinessOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    business_code: str
    name: str
    industry: str
    contact_email: Optional[str] = None
    is_demo: bool
    created_at: datetime


class NetworkCreate(BaseModel):
    business_id: int
    name: str = Field(..., min_length=2, max_length=128)
    ip_range: str = Field(..., min_length=7, max_length=64)
    gateway_ip: str = Field(..., min_length=7, max_length=45)
    router_model: Optional[str] = Field(default=None, max_length=128)
    router_mac: Optional[str] = Field(default=None, max_length=32)
    dns_server: Optional[str] = Field(default=None, max_length=45)
    monitoring_mode: Literal["demo_imported", "zeek_log", "firewall_log"] = "demo_imported"


class NetworkOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    business_id: int
    name: str
    ip_range: str
    gateway_ip: str
    router_model: Optional[str] = None
    router_mac: Optional[str] = None
    dns_server: Optional[str] = None
    monitoring_mode: str
    authorized_control_enabled: bool
    is_demo: bool
    created_at: datetime


class TrustedDeviceCreate(BaseModel):
    business_id: int
    network_id: int
    device_uid: str = Field(..., min_length=3, max_length=48)
    name: str = Field(..., min_length=2, max_length=128)
    device_type: Literal["router", "server", "desktop", "laptop", "printer", "mobile", "iot", "other"]
    ip_address: str = Field(..., min_length=7, max_length=45)
    mac_address: Optional[str] = Field(default=None, max_length=32)
    assigned_employee_id: Optional[int] = None
    is_trusted: bool = True
    is_online: bool = True


class TrustedDeviceUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=128)
    device_type: Optional[Literal["router", "server", "desktop", "laptop", "printer", "mobile", "iot", "other"]] = None
    ip_address: Optional[str] = Field(default=None, min_length=7, max_length=45)
    mac_address: Optional[str] = Field(default=None, max_length=32)
    assigned_employee_id: Optional[int] = None
    is_trusted: Optional[bool] = None
    status: Optional[Literal["trusted", "untrusted", "restricted"]] = None
    is_online: Optional[bool] = None


class TrustedDeviceOut(BaseModel):
    id: int
    business_id: int
    network_id: int
    device_uid: str
    name: str
    device_type: str
    ip_address: str
    mac_address: Optional[str] = None
    assigned_employee_id: Optional[int] = None
    assigned_employee_name: Optional[str] = None
    assigned_employee_code: Optional[str] = None
    status: str
    is_trusted: bool
    is_online: bool
    last_seen_at: Optional[datetime] = None
    is_demo: bool
    created_at: datetime


class NetworkLogCreate(BaseModel):
    network_id: int
    device_uid: Optional[str] = Field(default=None, max_length=48)
    source_ip: str = Field(..., min_length=7, max_length=45)
    destination_ip: str = Field(..., min_length=7, max_length=45)
    source_port: Optional[int] = Field(default=None, ge=1, le=65535)
    destination_port: Optional[int] = Field(default=None, ge=1, le=65535)
    protocol: str = Field(default="TCP", max_length=16)
    direction: Literal["inbound", "outbound", "internal"] = "outbound"
    activity_type: str = Field(..., min_length=2, max_length=48)
    bytes_transferred: int = Field(default=0, ge=0)
    packet_count: int = Field(default=1, ge=1)
    duration_ms: int = Field(default=10, ge=0)
    status: str = Field(default="allowed", max_length=24)
    log_source: str = Field(default="imported_firewall", max_length=32)


class RawLogImportRequest(BaseModel):
    network_id: int
    source_format: Literal["zeek_conn_tsv", "firewall_json"]
    raw_content: str = Field(..., min_length=5)


class NetworkLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    network_id: int
    device_uid: Optional[str] = None
    source_ip: str
    destination_ip: str
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: str
    direction: str
    activity_type: str
    bytes_transferred: int
    packet_count: int
    duration_ms: int
    status: str
    log_source: str
    is_demo: bool
    timestamp: datetime
