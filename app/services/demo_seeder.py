from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from app.models.models import (
    AuditLog,
    Business,
    DetectedDevice,
    Employee,
    EvidenceRecord,
    Incident,
    InvestigationEvent,
    LoginAttempt,
    Network,
    NetworkLog,
    ResponseAction,
    ResponseRecommendation,
    SecurityAlert,
    TrustedDevice,
)


def seed_demo_environment(db: Session, force_reset: bool = False) -> dict:
    """
    Populate a clearly labeled demonstration environment covering all 6 scenarios:
    1. Normal network activity
    2. Unknown laptop connecting to the network
    3. Port scanning activity
    4. Repeated failed login attempts
    5. Unusual outbound connections
    6. Multiple related suspicious events
    """
    existing_demo = db.query(Business).filter(Business.is_demo.is_(True)).first()
    if existing_demo and not force_reset:
        return {"seeded": False, "message": "Demo data already present."}

    if force_reset:
        # Remove demo records cleanly without removing non-demo user accounts
        db.query(ResponseAction).delete()
        db.query(ResponseRecommendation).delete()
        db.query(InvestigationEvent).delete()
        db.query(EvidenceRecord).delete()
        db.query(SecurityAlert).filter(SecurityAlert.is_demo.is_(True)).delete()
        db.query(Incident).filter(Incident.is_demo.is_(True)).delete()
        db.query(NetworkLog).filter(NetworkLog.is_demo.is_(True)).delete()
        db.query(DetectedDevice).filter(DetectedDevice.is_demo.is_(True)).delete()
        db.query(TrustedDevice).filter(TrustedDevice.is_demo.is_(True)).delete()
        db.query(Network).filter(Network.is_demo.is_(True)).delete()
        db.query(Business).filter(Business.is_demo.is_(True)).delete()
        db.query(LoginAttempt).filter(LoginAttempt.identifier.like("%demo%")).delete(synchronize_session=False)
        db.commit()

    now = datetime.now(timezone.utc)

    biz = Business(
        business_code="BIZ-MRD-01",
        name="Meridian Ridge Clinic (Demo Business)",
        industry="Healthcare & Outpatient Services",
        contact_email="it-security@meridian-demo.local",
        is_demo=True,
    )
    db.add(biz)
    db.flush()

    net = Network(
        business_id=biz.id,
        name="Meridian Main Office LAN (Demo)",
        ip_range="192.168.10.0/24",
        gateway_ip="192.168.10.1",
        router_model="UniFi Dream Machine Pro (Demo)",
        router_mac="74:AC:B9:10:00:01",
        dns_server="192.168.10.1",
        monitoring_mode="demo_imported",
        authorized_control_enabled=False,
        is_demo=True,
    )
    db.add(net)
    db.flush()

    emp_admin = db.query(Employee).filter(Employee.employee_code == "NV-ADM-001").first()
    emp_finance = db.query(Employee).filter(Employee.employee_code == "NV-EMP-104").first()
    emp_ops = db.query(Employee).filter(Employee.employee_code == "NV-EMP-108").first()

    trusted_specs = [
        {
            "device_uid": "DEV-RTR-001",
            "name": "Core Office Gateway Router",
            "device_type": "router",
            "ip_address": "192.168.10.1",
            "mac_address": "74:AC:B9:10:00:01",
            "assigned_employee_id": emp_admin.id if emp_admin else None,
            "is_online": True,
        },
        {
            "device_uid": "DEV-SRV-010",
            "name": "Clinic EHR & File Server",
            "device_type": "server",
            "ip_address": "192.168.10.10",
            "mac_address": "00:1B:21:8A:44:10",
            "assigned_employee_id": emp_admin.id if emp_admin else None,
            "is_online": True,
        },
        {
            "device_uid": "DEV-WKS-015",
            "name": "Security Admin Workstation",
            "device_type": "desktop",
            "ip_address": "192.168.10.15",
            "mac_address": "3C:7C:3F:51:12:15",
            "assigned_employee_id": emp_admin.id if emp_admin else None,
            "is_online": True,
        },
        {
            "device_uid": "DEV-WKS-024",
            "name": "Finance Workstation (Marcus)",
            "device_type": "desktop",
            "ip_address": "192.168.10.24",
            "mac_address": "D8:BB:C1:94:22:24",
            "assigned_employee_id": emp_finance.id if emp_finance else None,
            "is_online": True,
        },
        {
            "device_uid": "DEV-LPT-031",
            "name": "Operations Laptop (Sophia)",
            "device_type": "laptop",
            "ip_address": "192.168.10.31",
            "mac_address": "8C:85:90:67:33:31",
            "assigned_employee_id": emp_ops.id if emp_ops else None,
            "is_online": True,
        },
        {
            "device_uid": "DEV-PRT-042",
            "name": "Reception Laser Printer",
            "device_type": "printer",
            "ip_address": "192.168.10.42",
            "mac_address": "00:17:C8:30:42:42",
            "assigned_employee_id": emp_ops.id if emp_ops else None,
            "is_online": True,
        },
        {
            "device_uid": "DEV-LPT-055",
            "name": "Mobile Billing Tablet",
            "device_type": "laptop",
            "ip_address": "192.168.10.55",
            "mac_address": "F4:5C:89:11:55:55",
            "assigned_employee_id": emp_finance.id if emp_finance else None,
            "is_online": False,
        },
    ]

    trusted_by_uid = {}
    for spec in trusted_specs:
        td = TrustedDevice(
            business_id=biz.id,
            network_id=net.id,
            device_uid=spec["device_uid"],
            name=spec["name"],
            device_type=spec["device_type"],
            ip_address=spec["ip_address"],
            mac_address=spec["mac_address"],
            assigned_employee_id=spec["assigned_employee_id"],
            status="trusted",
            is_trusted=True,
            is_online=spec["is_online"],
            last_seen_at=now - timedelta(minutes=2 if spec["is_online"] else 185),
            is_demo=True,
        )
        db.add(td)
        db.flush()
        trusted_by_uid[td.device_uid] = td

        # Mirror discovered presence for online trusted devices
        db.add(
            DetectedDevice(
                network_id=net.id,
                trusted_device_id=td.id,
                device_uid=td.device_uid,
                hostname=td.name,
                device_type=td.device_type,
                ip_address=td.ip_address,
                mac_address=td.mac_address,
                vendor="Registered Asset",
                classification="trusted",
                notes="Matched against trusted device inventory.",
                is_online=td.is_online,
                first_seen_at=now - timedelta(days=7),
                last_seen_at=td.last_seen_at,
                is_demo=True,
            )
        )

    # Scenario 2: Unknown laptop connecting to the network
    unknown_laptop = DetectedDevice(
        network_id=net.id,
        trusted_device_id=None,
        device_uid="UNK-192-168-10-187",
        hostname="LAPTOP-GUEST-882",
        device_type="laptop",
        ip_address="192.168.10.187",
        mac_address="A4:83:E7:2F:91:0C",
        vendor="Unverified Wireless NIC (Demo)",
        classification="unknown",
        notes="Unfamiliar laptop observed via DHCP lease & ARP telemetry; requires owner verification.",
        is_online=True,
        first_seen_at=now - timedelta(minutes=42),
        last_seen_at=now - timedelta(minutes=3),
        is_demo=True,
    )
    db.add(unknown_laptop)

    # Secondary unfamiliar IoT/mobile device (benign candidate for admin review)
    unknown_phone = DetectedDevice(
        network_id=net.id,
        trusted_device_id=None,
        device_uid="UNK-192-168-10-204",
        hostname="android-visitor-409",
        device_type="mobile",
        ip_address="192.168.10.204",
        mac_address="9C:B6:D0:44:18:7A",
        vendor="Mobile Device (Demo)",
        classification="unknown",
        notes="Unregistered mobile device connected to office subnet without guest VLAN isolation.",
        is_online=True,
        first_seen_at=now - timedelta(minutes=18),
        last_seen_at=now - timedelta(minutes=6),
        is_demo=True,
    )
    db.add(unknown_phone)
    db.flush()

    logs = []

    # Scenario 1: Normal network activity across trusted workstations and server
    normal_events = [
        ("DEV-WKS-024", "192.168.10.24", "192.168.10.1", 51420, 53, "UDP", "internal", "dns_query", 240, 2, 4, "allowed", 65),
        ("DEV-WKS-024", "192.168.10.24", "192.168.10.10", 51422, 445, "TCP", "internal", "smb_file_sync", 48200, 38, 120, "allowed", 58),
        ("DEV-WKS-024", "192.168.10.24", "52.96.165.130", 51490, 443, "TCP", "outbound", "https_api", 18400, 22, 210, "allowed", 52),
        ("DEV-LPT-031", "192.168.10.31", "192.168.10.42", 52100, 9100, "TCP", "internal", "print_job", 156000, 94, 430, "allowed", 48),
        ("DEV-LPT-031", "192.168.10.31", "142.250.190.78", 52118, 443, "TCP", "outbound", "https_web", 24500, 28, 180, "allowed", 45),
        ("DEV-WKS-015", "192.168.10.15", "192.168.10.10", 50210, 443, "TCP", "internal", "admin_console", 11200, 16, 65, "allowed", 35),
        ("DEV-SRV-010", "192.168.10.10", "192.168.10.1", 49100, 123, "UDP", "outbound", "ntp_sync", 128, 2, 5, "allowed", 30),
        ("DEV-WKS-024", "192.168.10.24", "13.107.42.14", 51812, 443, "TCP", "outbound", "https_saas", 31200, 31, 240, "allowed", 24),
        ("DEV-LPT-031", "192.168.10.31", "192.168.10.10", 52340, 443, "TCP", "internal", "ehr_lookup", 9800, 14, 72, "allowed", 16),
        ("UNK-192-168-10-204", "192.168.10.204", "172.217.16.196", 58210, 443, "TCP", "outbound", "https_web", 6400, 11, 140, "allowed", 12),
    ]
    for uid, src, dst, sp, dp, proto, direction, act, byt, pkts, dur, st, mins_ago in normal_events:
        logs.append(
            NetworkLog(
                network_id=net.id,
                device_uid=uid,
                source_ip=src,
                destination_ip=dst,
                source_port=sp,
                destination_port=dp,
                protocol=proto,
                direction=direction,
                activity_type=act,
                bytes_transferred=byt,
                packet_count=pkts,
                duration_ms=dur,
                status=st,
                log_source="demo",
                is_demo=True,
                timestamp=now - timedelta(minutes=mins_ago),
            )
        )

    # Scenario 3 & 6: Port scanning activity from unknown laptop 192.168.10.187
    scan_ports = [21, 22, 23, 25, 80, 135, 139, 443, 445, 1433, 3306, 3389, 5900, 8080]
    for idx, port in enumerate(scan_ports):
        target = "192.168.10.10" if idx % 2 == 0 else "192.168.10.15"
        logs.append(
            NetworkLog(
                network_id=net.id,
                device_uid="UNK-192-168-10-187",
                source_ip="192.168.10.187",
                destination_ip=target,
                source_port=44100 + idx,
                destination_port=port,
                protocol="TCP",
                direction="internal",
                activity_type="port_probe",
                bytes_transferred=64,
                packet_count=2,
                duration_ms=3,
                status="rejected" if port not in (443, 445) else "allowed",
                log_source="demo",
                is_demo=True,
                timestamp=now - timedelta(minutes=22, seconds=idx * 3),
            )
        )

    # Scenario 4 & 6: Repeated failed login attempts (SSH / RDP / SMB auth bursts)
    for i in range(8):
        logs.append(
            NetworkLog(
                network_id=net.id,
                device_uid="UNK-192-168-10-187",
                source_ip="192.168.10.187",
                destination_ip="192.168.10.10",
                source_port=45200 + i,
                destination_port=22 if i < 5 else 3389,
                protocol="TCP",
                direction="internal",
                activity_type="auth_failure",
                bytes_transferred=412,
                packet_count=7,
                duration_ms=42,
                status="failed",
                log_source="demo",
                is_demo=True,
                timestamp=now - timedelta(minutes=19, seconds=i * 5),
            )
        )

    # Also add demo portal failed login attempt rows for correlation visibility
    for i in range(4):
        db.add(
            LoginAttempt(
                user_id=None,
                identifier=f"demo-probe-{i}@meridian-demo.local",
                employee_id_input="NV-ADM-001",
                login_portal="admin",
                ip_address="192.168.10.187",
                success=False,
                failure_reason="Demo simulated brute-force credential attempt",
                attempted_at=now - timedelta(minutes=18, seconds=i * 10),
            )
        )

    # Scenario 5 & 6: Unusual outbound connections (high-volume exfiltration-like & rare port)
    outbound_anomalies = [
        ("UNK-192-168-10-187", "192.168.10.187", "185.220.101.47", 49812, 4444, "TCP", "outbound", "unusual_outbound", 4850000, 3920, 14200, "flagged", 14),
        ("UNK-192-168-10-187", "192.168.10.187", "185.220.101.47", 49844, 4444, "TCP", "outbound", "unusual_outbound", 2150000, 1740, 8400, "flagged", 11),
        ("DEV-WKS-024", "192.168.10.24", "45.142.212.91", 55210, 8443, "TCP", "outbound", "unusual_outbound", 6420000, 4810, 18500, "flagged", 8),
    ]
    for uid, src, dst, sp, dp, proto, direction, act, byt, pkts, dur, st, mins_ago in outbound_anomalies:
        logs.append(
            NetworkLog(
                network_id=net.id,
                device_uid=uid,
                source_ip=src,
                destination_ip=dst,
                source_port=sp,
                destination_port=dp,
                protocol=proto,
                direction=direction,
                activity_type=act,
                bytes_transferred=byt,
                packet_count=pkts,
                duration_ms=dur,
                status=st,
                log_source="demo",
                is_demo=True,
                timestamp=now - timedelta(minutes=mins_ago),
            )
        )

    db.add_all(logs)
    db.flush()

    # Create initial alert for the unknown laptop discovery (Scenario 2)
    db.add(
        SecurityAlert(
            alert_code="ALT-DEMO-001",
            network_id=net.id,
            device_uid="UNK-192-168-10-187",
            source_ip="192.168.10.187",
            destination_ip="192.168.10.1",
            title="Unfamiliar Laptop Connected to Office Network (Demo)",
            description=(
                "Device LAPTOP-GUEST-882 (MAC A4:83:E7:2F:91:0C) obtained IP 192.168.10.187 "
                "and is not present in the trusted device registry. Verify device owner before classifying."
            ),
            category="unknown_device",
            severity="medium",
            detection_method="inventory_check",
            confidence=0.92,
            status="open",
            is_demo=True,
            detected_at=now - timedelta(minutes=40),
        )
    )

    db.add(
        AuditLog(
            user_id=None,
            actor_name="NETVIGIL System",
            actor_role="system",
            action="DEMO_ENVIRONMENT_SEEDED",
            resource_type="network",
            resource_id=biz.business_code,
            details="Initialized clearly labeled demonstration business, network, devices, and 6 test scenarios.",
            ip_address="127.0.0.1",
        )
    )
    db.commit()
    return {"seeded": True, "business_id": biz.id, "network_id": net.id, "log_count": len(logs)}
