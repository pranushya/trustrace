import hashlib
import json
from datetime import datetime, timezone
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.models.models import (
    DetectedDevice,
    EvidenceRecord,
    Incident,
    InvestigationEvent,
    LoginAttempt,
    Network,
    NetworkLog,
    ResponseRecommendation,
    SecurityAlert,
    TrustedDevice,
)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def compute_evidence_sha256(payload: dict) -> str:
    """Compute canonical SHA-256 digest for evidence integrity verification (not encryption)."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def run_autonomous_investigation(db: Session, incident: Incident, actor_user_id: int | None = None) -> dict:
    """
    Execute autonomous multi-stage investigation for an incident:
    1. Collect related network logs
    2. Retrieve trusted & detected device details
    3. Review previous activity & login attempts
    4. Connect related alerts
    5. Build chronological incident timeline (investigation_events)
    6. Identify suspicious patterns & create investigation report
    7. Generate Smart Response recommendations
    8. Store SHA-256 verified Digital Evidence Vault record
    """
    now = datetime.now(timezone.utc)
    incident.status = "investigating"
    db.flush()

    target_ip = incident.affected_ip
    target_uid = incident.affected_device_uid

    # 1. Collect related network logs
    log_q = db.query(NetworkLog).filter(NetworkLog.network_id == incident.network_id)
    if target_ip and target_uid:
        log_q = log_q.filter(
            or_(
                NetworkLog.source_ip == target_ip,
                NetworkLog.destination_ip == target_ip,
                NetworkLog.device_uid == target_uid,
            )
        )
    elif target_ip:
        log_q = log_q.filter(or_(NetworkLog.source_ip == target_ip, NetworkLog.destination_ip == target_ip))
    elif target_uid:
        log_q = log_q.filter(NetworkLog.device_uid == target_uid)

    related_logs = log_q.order_by(NetworkLog.timestamp.asc()).limit(100).all()

    # 2. Retrieve device details
    trusted_dev = None
    detected_dev = None
    if target_ip:
        trusted_dev = db.query(TrustedDevice).filter(TrustedDevice.ip_address == target_ip).first()
        detected_dev = db.query(DetectedDevice).filter(DetectedDevice.ip_address == target_ip).first()
    elif target_uid:
        trusted_dev = db.query(TrustedDevice).filter(TrustedDevice.device_uid == target_uid).first()
        detected_dev = db.query(DetectedDevice).filter(DetectedDevice.device_uid == target_uid).first()

    device_details = {
        "device_uid": target_uid or (trusted_dev.device_uid if trusted_dev else detected_dev.device_uid if detected_dev else None),
        "ip_address": target_ip or (trusted_dev.ip_address if trusted_dev else detected_dev.ip_address if detected_dev else None),
        "mac_address": (trusted_dev.mac_address if trusted_dev else None) or (detected_dev.mac_address if detected_dev else None),
        "hostname": (trusted_dev.name if trusted_dev else None) or (detected_dev.hostname if detected_dev else "Unknown"),
        "device_type": (trusted_dev.device_type if trusted_dev else None) or (detected_dev.device_type if detected_dev else "unknown"),
        "is_trusted": bool(trusted_dev and trusted_dev.is_trusted),
        "classification": detected_dev.classification if detected_dev else ("trusted" if trusted_dev else "unknown"),
        "assigned_employee": (
            trusted_dev.assigned_employee.user.full_name
            if trusted_dev and trusted_dev.assigned_employee and trusted_dev.assigned_employee.user
            else None
        ),
    }

    # 3. Review failed login attempts from same IP
    login_failures = []
    if target_ip:
        login_failures = (
            db.query(LoginAttempt)
            .filter(LoginAttempt.ip_address == target_ip, LoginAttempt.success.is_(False))
            .order_by(LoginAttempt.attempted_at.asc())
            .all()
        )

    # 4. Connect related alerts
    related_alerts = (
        db.query(SecurityAlert)
        .filter(
            or_(
                SecurityAlert.incident_id == incident.id,
                SecurityAlert.source_ip == target_ip if target_ip else False,
            )
        )
        .order_by(SecurityAlert.detected_at.asc())
        .all()
    )
    for al in related_alerts:
        al.incident_id = incident.id

    # 5. Clear prior automated timeline events if re-running & build chronological timeline
    db.query(InvestigationEvent).filter(InvestigationEvent.incident_id == incident.id).delete()

    timeline_entries = []
    if detected_dev and detected_dev.first_seen_at:
        timeline_entries.append(
            (
                _as_utc(detected_dev.first_seen_at),
                "device_observation",
                "Intruder Detector",
                f"Endpoint {device_details['hostname']} ({device_details['ip_address']}, MAC {device_details['mac_address'] or 'N/A'}) observed on network with classification '{device_details['classification']}'.",
                {"mac": device_details["mac_address"], "classification": device_details["classification"]},
            )
        )

    # Group logs by pattern for readable timeline
    port_probes = [l for l in related_logs if l.activity_type == "port_probe" or l.status == "rejected"]
    auth_fails = [l for l in related_logs if l.activity_type == "auth_failure" or l.status == "failed"]
    unusual_out = [
        l for l in related_logs
        if l.direction == "outbound" and (l.bytes_transferred >= 1_000_000 or l.destination_port in {4444, 8443, 1337, 6667})
    ]
    normal_logs = [l for l in related_logs if l not in port_probes and l not in auth_fails and l not in unusual_out]

    if normal_logs:
        timeline_entries.append(
            (
                _as_utc(normal_logs[0].timestamp),
                "baseline_activity",
                "Network Telemetry",
                f"Observed {len(normal_logs)} baseline connection(s) prior to or alongside anomalous events.",
                {"count": len(normal_logs)},
            )
        )

    if port_probes:
        ports = sorted({l.destination_port for l in port_probes if l.destination_port})
        targets = sorted({l.destination_ip for l in port_probes})
        timeline_entries.append(
            (
                _as_utc(port_probes[0].timestamp),
                "port_scanning_pattern",
                "Rule Engine",
                f"Sequential probing of {len(ports)} TCP ports ({', '.join(str(p) for p in ports[:10])}) against internal asset(s) {', '.join(targets)}.",
                {"ports": ports, "targets": targets, "probe_count": len(port_probes)},
            )
        )

    if auth_fails or login_failures:
        ts = _as_utc(auth_fails[0].timestamp) if auth_fails else _as_utc(login_failures[0].attempted_at)
        timeline_entries.append(
            (
                ts,
                "authentication_burst",
                "Auth & Log Monitor",
                f"Detected {len(auth_fails)} failed SSH/RDP/service login(s) and {len(login_failures)} failed portal sign-in attempt(s).",
                {"service_failures": len(auth_fails), "portal_failures": len(login_failures)},
            )
        )

    if unusual_out:
        total_out_bytes = sum(l.bytes_transferred for l in unusual_out)
        ext_targets = sorted({f"{l.destination_ip}:{l.destination_port}" for l in unusual_out})
        timeline_entries.append(
            (
                _as_utc(unusual_out[0].timestamp),
                "unusual_outbound_transfer",
                "Telemetry & ML Engine",
                f"High-volume outbound egress ({total_out_bytes:,} bytes across {len(unusual_out)} flow(s)) to {', '.join(ext_targets)}.",
                {"total_bytes": total_out_bytes, "destinations": ext_targets},
            )
        )

    for al in related_alerts:
        timeline_entries.append(
            (
                _as_utc(al.detected_at) or now,
                "security_alert_raised",
                al.detection_method,
                f"[{al.severity.upper()}] {al.title}",
                {"alert_code": al.alert_code, "category": al.category, "anomaly_score": al.anomaly_score},
            )
        )

    timeline_entries.sort(key=lambda item: item[0] or now)
    for ev_time, ev_type, source, desc, meta in timeline_entries:
        db.add(
            InvestigationEvent(
                incident_id=incident.id,
                event_time=ev_time or now,
                event_type=ev_type,
                source=source,
                description=desc,
                metadata_json=json.dumps(meta),
            )
        )

    # 6. Build structured investigation findings & report
    patterns = []
    if not device_details["is_trusted"]:
        patterns.append("Unverified / unregistered endpoint presence on corporate LAN")
    if port_probes:
        patterns.append(f"Port reconnaissance ({len({l.destination_port for l in port_probes if l.destination_port})} distinct ports)")
    if auth_fails or login_failures:
        patterns.append(f"Repeated authentication failures ({len(auth_fails) + len(login_failures)} events)")
    if unusual_out:
        patterns.append(f"High-volume / uncommon-port outbound egress ({sum(l.bytes_transferred for l in unusual_out):,} bytes)")

    findings = {
        "device_details": device_details,
        "related_log_count": len(related_logs),
        "related_alert_count": len(related_alerts),
        "failed_login_count": len(auth_fails) + len(login_failures),
        "identified_patterns": patterns,
        "analytical_note": (
            "Findings combine deterministic rule matches, inventory verification status, and statistical Isolation Forest signals. "
            "Confirm device ownership and inspect host logs before permanent remediation."
        ),
        "investigated_at": now.isoformat(),
    }

    summary_text = (
        f"Autonomous investigation for {incident.incident_code} ({device_details['ip_address'] or 'Unknown IP'}) "
        f"reviewed {len(related_logs)} network log(s), {len(related_alerts)} correlated alert(s), and {len(login_failures)} portal auth record(s). "
        f"Key patterns identified: {'; '.join(patterns) if patterns else 'Anomalous flow deviation requiring review'}."
    )

    incident.findings_json = json.dumps(findings)
    incident.summary = summary_text
    incident.investigated_at = now
    incident.status = "investigating"

    # 7. Generate Smart Response recommendations (idempotent check by action_type)
    existing_rec_types = {
        r.action_type
        for r in db.query(ResponseRecommendation).filter(ResponseRecommendation.incident_id == incident.id).all()
    }
    net = db.query(Network).filter(Network.id == incident.network_id).first()
    ctrl_enabled = bool(net and net.authorized_control_enabled)

    rec_candidates = []
    if not device_details["is_trusted"]:
        rec_candidates.append((
            "verify_device_owner",
            "Verify the Device Owner",
            f"Confirm whether {device_details['hostname']} ({device_details['ip_address']}, MAC {device_details['mac_address'] or 'Unknown'}) belongs to an authorized staff member or visitor before trusting.",
            "high",
            False,
        ))
        rec_candidates.append((
            "restrict_unauthorised_device",
            "Restrict Unauthorised Device Access",
            (
                "Execute network isolation via connected router control."
                if ctrl_enabled
                else "No authorized router/firewall control is connected. Manually disconnect or quarantine MAC/IP at your office router or DHCP server."
            ),
            "critical",
            True,
        ))

    if auth_fails or login_failures:
        rec_candidates.append((
            "review_login_attempts",
            "Review Suspicious Login Attempts",
            f"Audit the {len(auth_fails) + len(login_failures)} failed SSH/RDP and portal authentication attempts targeting internal resources.",
            "high",
            False,
        ))
        rec_candidates.append((
            "reset_credentials",
            "Reset Potentially Compromised Credentials",
            "Rotate passwords and enforce 2FA OTP for accounts targeted during the authentication failure burst.",
            "high",
            False,
        ))

    if unusual_out:
        rec_candidates.append((
            "investigate_outbound",
            "Investigate Unusual Outbound Connections",
            f"Inspect processes on {device_details['ip_address']} communicating with external hosts on high-risk ports ({', '.join(str(l.destination_port) for l in unusual_out[:3])}).",
            "critical",
            False,
        ))

    if port_probes or unusual_out:
        rec_candidates.append((
            "review_firewall_rules",
            "Review Firewall & Segmentation Rules",
            "Restrict lateral SMB/RDP/SSH access between workstation subnets and critical servers, and block unnecessary outbound ports.",
            "medium",
            False,
        ))

    rec_candidates.append((
        "escalate_admin",
        "Escalate Incident to Lead Administrator",
        f"Document investigation findings for {incident.incident_code} and confirm containment sign-off with leadership.",
        "medium",
        False,
    ))

    created_recs = 0
    for action_type, title, desc, priority, req_ctrl in rec_candidates:
        if action_type in existing_rec_types:
            continue
        db.add(
            ResponseRecommendation(
                incident_id=incident.id,
                title=title,
                description=desc,
                action_type=action_type,
                priority=priority,
                requires_network_control=req_ctrl,
                status="pending",
            )
        )
        created_recs += 1

    # 8. Store immutable Digital Evidence Vault record with SHA-256 integrity hash
    related_logs_payload = [
        {
            "id": l.id,
            "timestamp": l.timestamp.isoformat() if l.timestamp else None,
            "source_ip": l.source_ip,
            "destination_ip": l.destination_ip,
            "destination_port": l.destination_port,
            "protocol": l.protocol,
            "direction": l.direction,
            "activity_type": l.activity_type,
            "bytes_transferred": l.bytes_transferred,
            "status": l.status,
            "log_source": l.log_source,
        }
        for l in related_logs
    ]
    alert_info_payload = [
        {
            "alert_code": a.alert_code,
            "title": a.title,
            "category": a.category,
            "severity": a.severity,
            "detection_method": a.detection_method,
            "anomaly_score": a.anomaly_score,
            "detected_at": a.detected_at.isoformat() if a.detected_at else None,
        }
        for a in related_alerts
    ]
    report_payload = {
        "incident_code": incident.incident_code,
        "incident_type": incident.incident_type,
        "risk_level": incident.risk_level,
        "summary": summary_text,
        "findings": findings,
    }

    evidence_bundle = {
        "incident_code": incident.incident_code,
        "device_details": device_details,
        "ip_address": device_details["ip_address"],
        "detection_timestamp": (_as_utc(incident.detected_at) or now).isoformat(),
        "related_logs": related_logs_payload,
        "alert_info": alert_info_payload,
        "investigation_report": report_payload,
    }
    sha256_digest = compute_evidence_sha256(evidence_bundle)

    existing_ev = (
        db.query(EvidenceRecord)
        .filter(EvidenceRecord.incident_id == incident.id, EvidenceRecord.sha256_hash == sha256_digest)
        .first()
    )
    if not existing_ev:
        ev_count = db.query(EvidenceRecord).count() + 1
        db.add(
            EvidenceRecord(
                evidence_code=f"EVD-{int(now.timestamp())}-{ev_count:03d}",
                incident_id=incident.id,
                device_details_json=json.dumps(device_details),
                ip_address=device_details["ip_address"],
                detection_timestamp=_as_utc(incident.detected_at) or now,
                related_logs_json=json.dumps(related_logs_payload),
                alert_info_json=json.dumps(alert_info_payload),
                investigation_report_json=json.dumps(report_payload),
                sha256_hash=sha256_digest,
                created_by_user_id=actor_user_id,
                created_at=now,
            )
        )

    db.commit()
    db.refresh(incident)

    return {
        "incident_id": incident.id,
        "incident_code": incident.incident_code,
        "status": incident.status,
        "timeline_events": len(timeline_entries),
        "recommendations_created": created_recs,
        "evidence_sha256": sha256_digest,
    }
