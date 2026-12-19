from collections import defaultdict
from datetime import datetime, timezone
import json
from sqlalchemy.orm import Session

from app.models.models import (
    DetectedDevice,
    Incident,
    LoginAttempt,
    MLModelRun,
    NetworkLog,
    SecurityAlert,
)
from ml.prediction.predictor import get_model_metadata, predict_flows
from ml.training.train_isolation_forest import train_and_evaluate


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def ensure_ml_model_run_recorded(db: Session) -> MLModelRun:
    latest = db.query(MLModelRun).order_by(MLModelRun.trained_at.desc()).first()
    if latest:
        return latest

    meta = get_model_metadata()
    run = MLModelRun(
        model_name=meta["model_name"],
        dataset_name=meta["dataset_name"],
        sample_count=meta["sample_count"],
        feature_count=meta["feature_count"],
        contamination=meta["contamination"],
        precision_score=meta["precision_score"],
        recall_score=meta["recall_score"],
        f1_score=meta["f1_score"],
        roc_auc=meta.get("roc_auc"),
        false_positive_rate=meta["false_positive_rate"],
        model_path=meta["model_path"],
        evaluation_notes=meta["evaluation_notes"],
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def run_rule_and_ml_detection(db: Session) -> dict:
    """
    Execute:
    A. Rule-Based Detection (port scanning, repeated login failures, unusual outbound, high frequency, unfamiliar device behaviour)
    B. Isolation Forest ML Anomaly Detection over network logs
    C. Event Correlation Engine grouping related alerts into investigation cases (Incidents)
    """
    now = datetime.now(timezone.utc)
    ensure_ml_model_run_recorded(db)

    logs = db.query(NetworkLog).order_by(NetworkLog.timestamp.desc()).limit(500).all()
    detected_devices = {d.ip_address: d for d in db.query(DetectedDevice).all()}
    failed_portal_logins = (
        db.query(LoginAttempt).filter(LoginAttempt.success.is_(False)).all()
    )

    existing_keys = {
        (a.source_ip, a.category, a.detection_method)
        for a in db.query(SecurityAlert).filter(SecurityAlert.status.in_(["open", "acknowledged"])).all()
    }

    created_alerts: list[SecurityAlert] = []

    def _add_alert(
        *,
        code_prefix: str,
        network_id: int,
        device_uid: str | None,
        source_ip: str | None,
        destination_ip: str | None,
        title: str,
        description: str,
        category: str,
        severity: str,
        detection_method: str,
        anomaly_score: float | None = None,
        confidence: float = 0.85,
        is_demo: bool = True,
    ):
        key = (source_ip, category, detection_method)
        if key in existing_keys:
            return
        existing_keys.add(key)
        alert = SecurityAlert(
            alert_code=f"{code_prefix}-{int(now.timestamp())}-{len(created_alerts) + 1}",
            network_id=network_id,
            device_uid=device_uid,
            source_ip=source_ip,
            destination_ip=destination_ip,
            title=title,
            description=description,
            category=category,
            severity=severity,
            detection_method=detection_method,
            anomaly_score=anomaly_score,
            confidence=confidence,
            status="open",
            is_demo=is_demo,
            detected_at=now,
        )
        db.add(alert)
        created_alerts.append(alert)

    # Group logs by source_ip for rule evaluation
    logs_by_src = defaultdict(list)
    for log in logs:
        logs_by_src[log.source_ip].append(log)

    for src_ip, src_logs in logs_by_src.items():
        net_id = src_logs[0].network_id
        dev_uid = src_logs[0].device_uid
        is_demo = any(l.is_demo for l in src_logs)

        # Rule 1: Port Scanning (>= 5 distinct destination ports)
        distinct_ports = {
            l.destination_port for l in src_logs
            if l.destination_port is not None and (l.activity_type == "port_probe" or l.status == "rejected")
        }
        if len(distinct_ports) >= 5:
            targets = sorted({l.destination_ip for l in src_logs if l.activity_type == "port_probe"})
            _add_alert(
                code_prefix="ALT-SCAN",
                network_id=net_id,
                device_uid=dev_uid,
                source_ip=src_ip,
                destination_ip=targets[0] if targets else None,
                title=f"Port Scanning Behaviour Detected from {src_ip}",
                description=(
                    f"Source {src_ip} probed {len(distinct_ports)} distinct TCP ports "
                    f"({', '.join(str(p) for p in sorted(distinct_ports)[:8])}...) targeting internal host(s) {', '.join(targets)}."
                ),
                category="port_scanning",
                severity="high",
                detection_method="rule",
                confidence=0.94,
                is_demo=is_demo,
            )

        # Rule 2: Repeated Failed Login Attempts (network auth_failure or portal LoginAttempt)
        net_auth_fails = [l for l in src_logs if l.activity_type == "auth_failure" or l.status == "failed"]
        portal_fails = [p for p in failed_portal_logins if p.ip_address == src_ip]
        total_auth_fails = len(net_auth_fails) + len(portal_fails)
        if total_auth_fails >= 4:
            target_ip = net_auth_fails[0].destination_ip if net_auth_fails else None
            _add_alert(
                code_prefix="ALT-AUTH",
                network_id=net_id,
                device_uid=dev_uid,
                source_ip=src_ip,
                destination_ip=target_ip,
                title=f"Repeated Failed Login Attempts from {src_ip}",
                description=(
                    f"Observed {len(net_auth_fails)} failed service authentication events (SSH/RDP) "
                    f"and {len(portal_fails)} failed portal login attempts from {src_ip}."
                ),
                category="repeated_failed_logins",
                severity="high",
                detection_method="rule",
                confidence=0.93,
                is_demo=is_demo,
            )

        # Rule 3: Unusual Outbound Connections
        unusual_out = [
            l for l in src_logs
            if l.direction == "outbound"
            and (l.bytes_transferred >= 1_000_000 or l.destination_port in {4444, 8443, 1337, 6667, 31337})
        ]
        if unusual_out:
            max_bytes = max(l.bytes_transferred for l in unusual_out)
            ext_ips = sorted({l.destination_ip for l in unusual_out})
            ports = sorted({l.destination_port for l in unusual_out if l.destination_port})
            _add_alert(
                code_prefix="ALT-OUT",
                network_id=net_id,
                device_uid=dev_uid,
                source_ip=src_ip,
                destination_ip=ext_ips[0],
                title=f"Unusual Outbound Connection from {src_ip}",
                description=(
                    f"High-volume or uncommon-port outbound transfer ({max_bytes:,} bytes on port(s) "
                    f"{', '.join(str(p) for p in ports)}) to external destination {', '.join(ext_ips)}."
                ),
                category="unusual_outbound",
                severity="critical" if max_bytes >= 3_000_000 or 4444 in ports else "high",
                detection_method="rule",
                confidence=0.91,
                is_demo=is_demo,
            )

        # Rule 4: Unexpected Connection Frequency
        if len(src_logs) >= 12:
            _add_alert(
                code_prefix="ALT-FREQ",
                network_id=net_id,
                device_uid=dev_uid,
                source_ip=src_ip,
                destination_ip=None,
                title=f"Unexpected Connection Frequency from {src_ip}",
                description=f"Host {src_ip} generated {len(src_logs)} connection events in the current monitoring window.",
                category="unexpected_frequency",
                severity="medium",
                detection_method="rule",
                confidence=0.80,
                is_demo=is_demo,
            )

        # Rule 5: Unfamiliar Device Exhibiting Suspicious Activity
        det_dev = detected_devices.get(src_ip)
        if det_dev and det_dev.classification in ("unknown", "suspicious") and (len(distinct_ports) >= 3 or unusual_out or net_auth_fails):
            _add_alert(
                code_prefix="ALT-UNKBEH",
                network_id=net_id,
                device_uid=det_dev.device_uid,
                source_ip=src_ip,
                destination_ip=None,
                title=f"Unfamiliar Device Exhibiting Suspicious Behaviour ({src_ip})",
                description=(
                    f"Unverified device {det_dev.hostname or src_ip} is not in the trusted registry and triggered "
                    "multiple anomalous activity rules."
                ),
                category="unfamiliar_device_behaviour",
                severity="critical",
                detection_method="rule",
                confidence=0.96,
                is_demo=is_demo,
            )

    # B. Machine Learning Detection (Isolation Forest)
    flow_dicts = [
        {
            "duration_ms": l.duration_ms,
            "bytes_transferred": l.bytes_transferred,
            "packet_count": l.packet_count,
            "destination_port": l.destination_port or 0,
            "direction": l.direction,
            "status": l.status,
        }
        for l in logs
    ]
    predictions = predict_flows(flow_dicts)
    ml_anomalies_by_src = defaultdict(list)
    for log, pred in zip(logs, predictions):
        if pred["is_anomaly"]:
            ml_anomalies_by_src[log.source_ip].append((log, pred))

    for src_ip, items in ml_anomalies_by_src.items():
        top_log, top_pred = max(items, key=lambda pair: pair[1]["anomaly_score"])
        _add_alert(
            code_prefix="ALT-ML",
            network_id=top_log.network_id,
            device_uid=top_log.device_uid,
            source_ip=src_ip,
            destination_ip=top_log.destination_ip,
            title=f"Isolation Forest Statistical Anomaly ({src_ip})",
            description=(
                f"Unsupervised Isolation Forest flagged {len(items)} flow(s) from {src_ip} "
                f"(peak anomaly score {top_pred['anomaly_score']:.2f}, target {top_log.destination_ip}:{top_log.destination_port}). "
                "Note: Statistical anomaly detection alone does not prove an attack."
            ),
            category="ml_anomaly",
            severity="high" if top_pred["anomaly_score"] >= 0.72 else "medium",
            detection_method="isolation_forest",
            anomaly_score=top_pred["anomaly_score"],
            confidence=round(top_pred["anomaly_score"], 2),
            is_demo=top_log.is_demo,
        )

    db.flush()

    # C. Correlation Engine: group related unlinked alerts by source_ip into Incidents
    unlinked_alerts = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.incident_id.is_(None), SecurityAlert.status.in_(["open", "acknowledged"]))
        .all()
    )
    by_corr_key = defaultdict(list)
    for al in unlinked_alerts:
        key = al.source_ip or al.device_uid or f"alert-{al.id}"
        by_corr_key[key].append(al)

    correlated_incidents = 0
    for corr_key, group in by_corr_key.items():
        # Correlate when there are >= 2 related events OR a high/critical alert
        severities = [a.severity for a in group]
        if len(group) < 2 and "critical" not in severities and "high" not in severities:
            continue

        existing_inc = (
            db.query(Incident)
            .filter(Incident.correlation_key == corr_key, Incident.status.in_(["open", "investigating"]))
            .first()
        )
        if not existing_inc:
            net_id = group[0].network_id
            categories = sorted({a.category for a in group})
            risk = "critical" if ("critical" in severities or len(categories) >= 3) else "high"
            inc_type = "multi_stage_suspicious_activity" if len(categories) >= 2 else categories[0]
            existing_inc = Incident(
                incident_code=f"INC-{int(now.timestamp())}-{correlated_incidents + 1}",
                network_id=net_id,
                title=f"Correlated Security Case: {corr_key} ({len(group)} related signals)",
                incident_type=inc_type,
                affected_device_uid=next((a.device_uid for a in group if a.device_uid), None),
                affected_ip=corr_key if "." in corr_key else None,
                risk_level=risk,
                status="open",
                summary=f"Correlated {len(group)} alerts across categories: {', '.join(categories)}. Ready for autonomous investigation.",
                findings_json=json.dumps({"categories": categories, "alert_count": len(group)}),
                correlation_key=corr_key,
                detected_at=min((_as_utc(a.detected_at) for a in group if a.detected_at), default=now),
                is_demo=any(a.is_demo for a in group),
            )
            db.add(existing_inc)
            db.flush()
            correlated_incidents += 1

        for al in group:
            al.incident_id = existing_inc.id

    db.commit()
    return {
        "new_alerts_created": len(created_alerts),
        "ml_anomalous_hosts": len(ml_anomalies_by_src),
        "correlated_incidents_created": correlated_incidents,
        "total_open_alerts": db.query(SecurityAlert).filter(SecurityAlert.status == "open").count(),
    }


def retrain_and_record_ml_model(db: Session, contamination: float = 0.13) -> MLModelRun:
    meta = train_and_evaluate(contamination=contamination)
    run = MLModelRun(
        model_name=meta["model_name"],
        dataset_name=meta["dataset_name"],
        sample_count=meta["sample_count"],
        feature_count=meta["feature_count"],
        contamination=meta["contamination"],
        precision_score=meta["precision_score"],
        recall_score=meta["recall_score"],
        f1_score=meta["f1_score"],
        roc_auc=meta.get("roc_auc"),
        false_positive_rate=meta["false_positive_rate"],
        model_path=meta["model_path"],
        evaluation_notes=meta["evaluation_notes"],
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run
