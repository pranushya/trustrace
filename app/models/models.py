from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship
from app.database.session import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    employee_id = Column(String(32), unique=True, nullable=False, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(128), unique=True, nullable=False, index=True)
    full_name = Column(String(128), nullable=False)
    password_hash = Column(String(256), nullable=False)
    role = Column(String(24), nullable=False, default="employee", index=True)
    is_active = Column(Boolean, nullable=False, default=True)
    otp_enabled = Column(Boolean, nullable=False, default=False)
    otp_secret = Column(String(64), nullable=True)
    failed_attempts = Column(Integer, nullable=False, default=0)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    reset_token_hash = Column(String(128), nullable=True)
    reset_token_expires = Column(DateTime(timezone=True), nullable=True)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    employee_profile = relationship("Employee", back_populates="user", uselist=False)
    login_attempts = relationship("LoginAttempt", back_populates="user")


class Employee(Base):
    __tablename__ = "employees"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    employee_code = Column(String(32), unique=True, nullable=False, index=True)
    department = Column(String(64), nullable=False, default="Operations")
    job_title = Column(String(64), nullable=False, default="Staff Member")
    phone = Column(String(32), nullable=True)
    status = Column(String(24), nullable=False, default="active")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    user = relationship("User", back_populates="employee_profile")
    assigned_devices = relationship("TrustedDevice", back_populates="assigned_employee")


class Business(Base):
    __tablename__ = "businesses"

    id = Column(Integer, primary_key=True, index=True)
    business_code = Column(String(32), unique=True, nullable=False, index=True)
    name = Column(String(128), nullable=False)
    industry = Column(String(64), nullable=False, default="Small Business")
    contact_email = Column(String(128), nullable=True)
    is_demo = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    networks = relationship("Network", back_populates="business", cascade="all, delete-orphan")
    trusted_devices = relationship("TrustedDevice", back_populates="business", cascade="all, delete-orphan")


class Network(Base):
    __tablename__ = "networks"

    id = Column(Integer, primary_key=True, index=True)
    business_id = Column(Integer, ForeignKey("businesses.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(128), nullable=False)
    ip_range = Column(String(64), nullable=False)
    gateway_ip = Column(String(45), nullable=False)
    router_model = Column(String(128), nullable=True)
    router_mac = Column(String(32), nullable=True)
    dns_server = Column(String(45), nullable=True)
    monitoring_mode = Column(String(32), nullable=False, default="demo_imported")
    authorized_control_enabled = Column(Boolean, nullable=False, default=False)
    is_demo = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    business = relationship("Business", back_populates="networks")
    trusted_devices = relationship("TrustedDevice", back_populates="network", cascade="all, delete-orphan")
    detected_devices = relationship("DetectedDevice", back_populates="network", cascade="all, delete-orphan")
    network_logs = relationship("NetworkLog", back_populates="network", cascade="all, delete-orphan")
    security_alerts = relationship("SecurityAlert", back_populates="network", cascade="all, delete-orphan")
    incidents = relationship("Incident", back_populates="network", cascade="all, delete-orphan")


class TrustedDevice(Base):
    __tablename__ = "trusted_devices"

    id = Column(Integer, primary_key=True, index=True)
    business_id = Column(Integer, ForeignKey("businesses.id", ondelete="CASCADE"), nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("networks.id", ondelete="CASCADE"), nullable=False, index=True)
    device_uid = Column(String(48), unique=True, nullable=False, index=True)
    name = Column(String(128), nullable=False)
    device_type = Column(String(32), nullable=False)
    ip_address = Column(String(45), nullable=False, index=True)
    mac_address = Column(String(32), nullable=True, index=True)
    assigned_employee_id = Column(Integer, ForeignKey("employees.id", ondelete="SET NULL"), nullable=True, index=True)
    status = Column(String(24), nullable=False, default="trusted")
    is_trusted = Column(Boolean, nullable=False, default=True)
    is_online = Column(Boolean, nullable=False, default=True)
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
    is_demo = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    business = relationship("Business", back_populates="trusted_devices")
    network = relationship("Network", back_populates="trusted_devices")
    assigned_employee = relationship("Employee", back_populates="assigned_devices")


class DetectedDevice(Base):
    __tablename__ = "detected_devices"

    id = Column(Integer, primary_key=True, index=True)
    network_id = Column(Integer, ForeignKey("networks.id", ondelete="CASCADE"), nullable=False, index=True)
    trusted_device_id = Column(Integer, ForeignKey("trusted_devices.id", ondelete="SET NULL"), nullable=True)
    device_uid = Column(String(48), unique=True, nullable=False, index=True)
    hostname = Column(String(128), nullable=True)
    device_type = Column(String(32), nullable=False, default="unknown")
    ip_address = Column(String(45), nullable=False, index=True)
    mac_address = Column(String(32), nullable=True, index=True)
    vendor = Column(String(64), nullable=True)
    classification = Column(String(24), nullable=False, default="unknown", index=True)
    notes = Column(Text, nullable=True)
    is_online = Column(Boolean, nullable=False, default=True)
    first_seen_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    last_seen_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    is_demo = Column(Boolean, nullable=False, default=False)

    network = relationship("Network", back_populates="detected_devices")


class NetworkLog(Base):
    __tablename__ = "network_logs"

    id = Column(Integer, primary_key=True, index=True)
    network_id = Column(Integer, ForeignKey("networks.id", ondelete="CASCADE"), nullable=False, index=True)
    device_uid = Column(String(48), nullable=True, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    destination_ip = Column(String(45), nullable=False, index=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True, index=True)
    protocol = Column(String(16), nullable=False, default="TCP")
    direction = Column(String(16), nullable=False, default="outbound", index=True)
    activity_type = Column(String(48), nullable=False, index=True)
    bytes_transferred = Column(Integer, nullable=False, default=0)
    packet_count = Column(Integer, nullable=False, default=1)
    duration_ms = Column(Integer, nullable=False, default=10)
    status = Column(String(24), nullable=False, default="allowed")
    log_source = Column(String(32), nullable=False, default="demo")
    is_demo = Column(Boolean, nullable=False, default=False)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    network = relationship("Network", back_populates="network_logs")

    __table_args__ = (
        Index("ix_network_logs_src_ts", "source_ip", "timestamp"),
        Index("ix_network_logs_device_ts", "device_uid", "timestamp"),
    )


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_code = Column(String(32), unique=True, nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("networks.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(192), nullable=False)
    incident_type = Column(String(64), nullable=False, index=True)
    affected_device_uid = Column(String(48), nullable=True, index=True)
    affected_ip = Column(String(45), nullable=True, index=True)
    risk_level = Column(String(24), nullable=False, default="medium", index=True)
    status = Column(String(24), nullable=False, default="open", index=True)
    summary = Column(Text, nullable=True)
    findings_json = Column(Text, nullable=True)
    correlation_key = Column(String(128), nullable=True, index=True)
    detected_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    investigated_at = Column(DateTime(timezone=True), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    is_demo = Column(Boolean, nullable=False, default=False)

    network = relationship("Network", back_populates="incidents")
    alerts = relationship("SecurityAlert", back_populates="incident")
    investigation_events = relationship("InvestigationEvent", back_populates="incident", cascade="all, delete-orphan")
    recommendations = relationship("ResponseRecommendation", back_populates="incident", cascade="all, delete-orphan")
    evidence_records = relationship("EvidenceRecord", back_populates="incident", cascade="all, delete-orphan")


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_code = Column(String(32), unique=True, nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("networks.id", ondelete="CASCADE"), nullable=False, index=True)
    device_uid = Column(String(48), nullable=True, index=True)
    source_ip = Column(String(45), nullable=True, index=True)
    destination_ip = Column(String(45), nullable=True)
    title = Column(String(192), nullable=False)
    description = Column(Text, nullable=False)
    category = Column(String(48), nullable=False, index=True)
    severity = Column(String(24), nullable=False, default="medium", index=True)
    detection_method = Column(String(24), nullable=False, default="rule", index=True)
    anomaly_score = Column(Float, nullable=True)
    confidence = Column(Float, nullable=True)
    status = Column(String(24), nullable=False, default="open", index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True)
    is_demo = Column(Boolean, nullable=False, default=False)
    detected_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    network = relationship("Network", back_populates="security_alerts")
    incident = relationship("Incident", back_populates="alerts")


class InvestigationEvent(Base):
    __tablename__ = "investigation_events"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    event_time = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    event_type = Column(String(48), nullable=False)
    source = Column(String(64), nullable=False)
    description = Column(Text, nullable=False)
    metadata_json = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    incident = relationship("Incident", back_populates="investigation_events")


class ResponseRecommendation(Base):
    __tablename__ = "response_recommendations"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(192), nullable=False)
    description = Column(Text, nullable=False)
    action_type = Column(String(48), nullable=False)
    priority = Column(String(24), nullable=False, default="medium")
    requires_network_control = Column(Boolean, nullable=False, default=False)
    status = Column(String(24), nullable=False, default="pending", index=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    incident = relationship("Incident", back_populates="recommendations")
    actions = relationship("ResponseAction", back_populates="recommendation", cascade="all, delete-orphan")


class ResponseAction(Base):
    __tablename__ = "response_actions"

    id = Column(Integer, primary_key=True, index=True)
    recommendation_id = Column(Integer, ForeignKey("response_recommendations.id", ondelete="CASCADE"), nullable=False, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    performed_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    decision = Column(String(24), nullable=False)
    notes = Column(Text, nullable=True)
    executed_on_control = Column(Boolean, nullable=False, default=False)
    performed_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    recommendation = relationship("ResponseRecommendation", back_populates="actions")


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"

    id = Column(Integer, primary_key=True, index=True)
    evidence_code = Column(String(32), unique=True, nullable=False, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    device_details_json = Column(Text, nullable=False)
    ip_address = Column(String(45), nullable=True)
    detection_timestamp = Column(DateTime(timezone=True), nullable=False)
    related_logs_json = Column(Text, nullable=False)
    alert_info_json = Column(Text, nullable=False)
    investigation_report_json = Column(Text, nullable=False)
    sha256_hash = Column(String(64), nullable=False, index=True)
    created_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    incident = relationship("Incident", back_populates="evidence_records")


class LoginAttempt(Base):
    __tablename__ = "login_attempts"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    identifier = Column(String(128), nullable=False, index=True)
    employee_id_input = Column(String(32), nullable=True)
    login_portal = Column(String(24), nullable=False, default="employee")
    ip_address = Column(String(45), nullable=False, default="127.0.0.1")
    success = Column(Boolean, nullable=False, default=False)
    failure_reason = Column(String(128), nullable=True)
    attempted_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    user = relationship("User", back_populates="login_attempts")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    actor_name = Column(String(128), nullable=False)
    actor_role = Column(String(24), nullable=False)
    action = Column(String(64), nullable=False, index=True)
    resource_type = Column(String(48), nullable=False, index=True)
    resource_id = Column(String(64), nullable=True)
    details = Column(Text, nullable=True)
    ip_address = Column(String(45), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)


class MLModelRun(Base):
    __tablename__ = "ml_model_runs"

    id = Column(Integer, primary_key=True, index=True)
    model_name = Column(String(64), nullable=False)
    dataset_name = Column(String(128), nullable=False)
    sample_count = Column(Integer, nullable=False)
    feature_count = Column(Integer, nullable=False)
    contamination = Column(Float, nullable=False)
    precision_score = Column(Float, nullable=False)
    recall_score = Column(Float, nullable=False)
    f1_score = Column(Float, nullable=False)
    roc_auc = Column(Float, nullable=True)
    false_positive_rate = Column(Float, nullable=False)
    model_path = Column(String(256), nullable=False)
    evaluation_notes = Column(Text, nullable=False)
    trained_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
