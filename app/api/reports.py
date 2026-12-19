import csv
import io
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Response
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.models import (
    DetectedDevice,
    Employee,
    EvidenceRecord,
    Incident,
    Network,
    NetworkLog,
    SecurityAlert,
    TrustedDevice,
    User,
)
from app.security.auth import get_current_user, require_admin

router = APIRouter(prefix="/api/reports", tags=["Dashboard, Reports & Analytics"])


@router.get("/dashboard")
def get_dashboard_overview(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    primary_net = db.query(Network).order_by(Network.id.asc()).first()

    if current_user.role != "admin":
        emp = db.query(Employee).filter(Employee.user_id == current_user.id).first()
        assigned = (
            db.query(TrustedDevice).filter(TrustedDevice.assigned_employee_id == emp.id).all()
            if emp
            else []
        )
        uids = [d.device_uid for d in assigned]
        recent_logs = (
            db.query(NetworkLog)
            .filter(NetworkLog.device_uid.in_(uids))
            .order_by(NetworkLog.timestamp.desc())
            .limit(10)
            .all()
            if uids
            else []
        )
        return {
            "role": "employee",
            "is_demo_environment": bool(primary_net.is_demo) if primary_net else True,
            "network_health": "operational",
            "metrics": {
                "assigned_devices": len(assigned),
                "online_devices": sum(1 for d in assigned if d.is_online),
                "trusted_devices": sum(1 for d in assigned if d.is_trusted),
            },
            "recent_logs": [
                {
                    "id": l.id,
                    "device_uid": l.device_uid,
                    "source_ip": l.source_ip,
                    "destination_ip": l.destination_ip,
                    "destination_port": l.destination_port,
                    "protocol": l.protocol,
                    "activity_type": l.activity_type,
                    "status": l.status,
                    "is_demo": l.is_demo,
                    "timestamp": l.timestamp.isoformat() if l.timestamp else None,
                }
                for l in recent_logs
            ],
        }

    trusted_devs = db.query(TrustedDevice).all()
    detected_devs = db.query(DetectedDevice).all()
    alerts = db.query(SecurityAlert).all()
    incidents = db.query(Incident).all()
    recent_logs = db.query(NetworkLog).order_by(NetworkLog.timestamp.desc()).limit(10).all()

    total_registered = len(trusted_devs)
    connected_devices = sum(1 for d in detected_devs if d.is_online)
    unknown_devices = sum(1 for d in detected_devs if d.classification in ("unknown", "suspicious"))
    active_alerts = sum(1 for a in alerts if a.status in ("open", "acknowledged"))
    critical_alerts = sum(1 for a in alerts if a.severity == "critical" and a.status != "resolved")
    critical_incidents = sum(1 for i in incidents if i.risk_level == "critical" and i.status != "resolved")

    health = "healthy"
    if critical_alerts > 0 or critical_incidents > 0:
        health = "attention_required"
    elif active_alerts > 0 or unknown_devices > 0:
        health = "elevated"

    # Threat distribution chart
    cat_counts = defaultdict(int)
    for al in alerts:
        cat_counts[al.category.replace("_", " ").title()] += 1
    threat_distribution = [{"category": k, "count": v} for k, v in sorted(cat_counts.items())]

    # Device status chart
    trusted_online = sum(1 for d in trusted_devs if d.is_trusted and d.is_online)
    trusted_offline = sum(1 for d in trusted_devs if d.is_trusted and not d.is_online)
    unk_count = sum(1 for d in detected_devs if d.classification == "unknown")
    susp_count = sum(1 for d in detected_devs if d.classification == "suspicious")
    device_status = [
        {"status": "Trusted Online", "count": trusted_online},
        {"status": "Trusted Offline", "count": trusted_offline},
        {"status": "Unknown", "count": unk_count},
        {"status": "Suspicious", "count": susp_count},
    ]

    recent_alerts = sorted(alerts, key=lambda a: a.detected_at or datetime.min.replace(tzinfo=timezone.utc), reverse=True)[:8]

    return {
        "role": "admin",
        "is_demo_environment": bool(primary_net.is_demo) if primary_net else True,
        "network_health": health,
        "metrics": {
            "total_registered_devices": total_registered,
            "connected_devices": connected_devices,
            "unknown_devices": unknown_devices,
            "active_security_alerts": active_alerts,
            "critical_incidents": critical_incidents,
            "total_alerts": len(alerts),
            "investigated_incidents": sum(1 for i in incidents if i.investigated_at is not None),
            "resolved_incidents": sum(1 for i in incidents if i.status == "resolved"),
        },
        "threat_distribution": threat_distribution,
        "device_status": device_status,
        "recent_logs": [
            {
                "id": l.id,
                "device_uid": l.device_uid,
                "source_ip": l.source_ip,
                "destination_ip": l.destination_ip,
                "destination_port": l.destination_port,
                "protocol": l.protocol,
                "activity_type": l.activity_type,
                "status": l.status,
                "is_demo": l.is_demo,
                "timestamp": l.timestamp.isoformat() if l.timestamp else None,
            }
            for l in recent_logs
        ],
        "recent_alerts": [
            {
                "id": a.id,
                "alert_code": a.alert_code,
                "title": a.title,
                "severity": a.severity,
                "category": a.category,
                "detection_method": a.detection_method,
                "status": a.status,
                "is_demo": a.is_demo,
                "detected_at": a.detected_at.isoformat() if a.detected_at else None,
            }
            for a in recent_alerts
        ],
    }


def _filtered_report_records(
    db: Session,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    device_uid: Optional[str] = None,
    incident_id: Optional[int] = None,
):
    alert_q = db.query(SecurityAlert)
    inc_q = db.query(Incident)
    log_q = db.query(NetworkLog)

    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from)
            alert_q = alert_q.filter(SecurityAlert.detected_at >= dt_from)
            inc_q = inc_q.filter(Incident.detected_at >= dt_from)
            log_q = log_q.filter(NetworkLog.timestamp >= dt_from)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date_from ISO format.")
    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to)
            alert_q = alert_q.filter(SecurityAlert.detected_at <= dt_to)
            inc_q = inc_q.filter(Incident.detected_at <= dt_to)
            log_q = log_q.filter(NetworkLog.timestamp <= dt_to)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date_to ISO format.")
    if device_uid:
        alert_q = alert_q.filter(SecurityAlert.device_uid == device_uid)
        inc_q = inc_q.filter(Incident.affected_device_uid == device_uid)
        log_q = log_q.filter(NetworkLog.device_uid == device_uid)
    if incident_id is not None:
        alert_q = alert_q.filter(SecurityAlert.incident_id == incident_id)
        inc_q = inc_q.filter(Incident.id == incident_id)

    alerts = alert_q.order_by(SecurityAlert.detected_at.desc()).all()
    incidents = inc_q.order_by(Incident.detected_at.desc()).all()
    logs = log_q.order_by(NetworkLog.timestamp.desc()).all()
    return alerts, incidents, logs


@router.get("/analytics")
def get_reports_analytics(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    device_uid: Optional[str] = None,
    incident_id: Optional[int] = None,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    alerts, incidents, logs = _filtered_report_records(db, date_from, date_to, device_uid, incident_id)
    trusted_devs = db.query(TrustedDevice).all()
    detected_devs = db.query(DetectedDevice).all()
    evidence_count = db.query(EvidenceRecord).count()

    # Threat distribution & category comparison
    cat_map = defaultdict(lambda: {"category": "", "rule": 0, "ml": 0, "inventory": 0, "total": 0})
    for a in alerts:
        label = a.category.replace("_", " ").title()
        cat_map[label]["category"] = label
        cat_map[label]["total"] += 1
        if a.detection_method == "isolation_forest":
            cat_map[label]["ml"] += 1
        elif a.detection_method == "inventory_check":
            cat_map[label]["inventory"] += 1
        else:
            cat_map[label]["rule"] += 1

    # Daily & Weekly activity aggregation from logs & alerts
    daily_map = defaultdict(lambda: {"day": "", "connections": 0, "alerts": 0})
    for l in logs:
        day_str = l.timestamp.strftime("%Y-%m-%d") if l.timestamp else "Unknown"
        daily_map[day_str]["day"] = day_str
        daily_map[day_str]["connections"] += 1
    for a in alerts:
        day_str = a.detected_at.strftime("%Y-%m-%d") if a.detected_at else "Unknown"
        daily_map[day_str]["day"] = day_str
        daily_map[day_str]["alerts"] += 1

    # Device status
    device_status = [
        {"status": "Trusted Online", "count": sum(1 for d in trusted_devs if d.is_trusted and d.is_online)},
        {"status": "Trusted Offline", "count": sum(1 for d in trusted_devs if d.is_trusted and not d.is_online)},
        {"status": "Unknown", "count": sum(1 for d in detected_devs if d.classification == "unknown")},
        {"status": "Suspicious", "count": sum(1 for d in detected_devs if d.classification == "suspicious")},
    ]

    # Incident history by status
    inc_status_map = defaultdict(int)
    for inc in incidents:
        inc_status_map[inc.status.title()] += 1

    return {
        "has_demo_data": any(a.is_demo for a in alerts) or any(d.is_demo for d in trusted_devs),
        "kpis": {
            "total_registered_devices": len(trusted_devs),
            "connected_devices": sum(1 for d in detected_devs if d.is_online),
            "unknown_devices": sum(1 for d in detected_devs if d.classification in ("unknown", "suspicious")),
            "total_security_alerts": len(alerts),
            "critical_alerts": sum(1 for a in alerts if a.severity == "critical"),
            "investigated_incidents": sum(1 for i in incidents if i.investigated_at is not None),
            "resolved_incidents": sum(1 for i in incidents if i.status == "resolved"),
            "evidence_records": evidence_count,
        },
        "threat_distribution": list(cat_map.values()),
        "daily_activity": sorted(daily_map.values(), key=lambda x: x["day"]),
        "device_status": device_status,
        "incident_history": [{"status": k, "count": v} for k, v in inc_status_map.items()],
        "filter_options": {
            "devices": [{"device_uid": d.device_uid, "name": d.name} for d in trusted_devs],
            "incidents": [{"id": i.id, "incident_code": i.incident_code, "title": i.title} for i in db.query(Incident).all()],
        },
    }


@router.get("/export/csv")
def export_csv_report(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    device_uid: Optional[str] = None,
    incident_id: Optional[int] = None,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    alerts, incidents, _ = _filtered_report_records(db, date_from, date_to, device_uid, incident_id)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["NETVIGIL Security Report", "Generated UTC", datetime.now(timezone.utc).isoformat()])
    writer.writerow([])
    writer.writerow(["Section", "Code", "Title / Summary", "Severity / Risk", "Category / Type", "Status", "Source / IP", "Detected At", "Demo Tag"])

    for inc in incidents:
        writer.writerow([
            "Incident",
            inc.incident_code,
            inc.title,
            inc.risk_level,
            inc.incident_type,
            inc.status,
            inc.affected_ip or inc.affected_device_uid or "N/A",
            inc.detected_at.isoformat() if inc.detected_at else "",
            "DEMO" if inc.is_demo else "LIVE",
        ])

    for al in alerts:
        writer.writerow([
            "SecurityAlert",
            al.alert_code,
            al.title,
            al.severity,
            f"{al.category} ({al.detection_method})",
            al.status,
            al.source_ip or "N/A",
            al.detected_at.isoformat() if al.detected_at else "",
            "DEMO" if al.is_demo else "LIVE",
        ])

    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="netvigil_security_report.csv"'},
    )


@router.get("/export/pdf")
def export_pdf_report(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    device_uid: Optional[str] = None,
    incident_id: Optional[int] = None,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    alerts, incidents, logs = _filtered_report_records(db, date_from, date_to, device_uid, incident_id)
    trusted_count = db.query(TrustedDevice).count()
    unknown_count = db.query(DetectedDevice).filter(DetectedDevice.classification.in_(["unknown", "suspicious"])).count()

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, title="NETVIGIL Security Report")
    styles = getSampleStyleSheet()
    elements = []

    elements.append(Paragraph("NETVIGIL — Enterprise Network Security Report", styles["Title"]))
    elements.append(
        Paragraph(
            f"Tagline: Watch Every Connection. Detect Every Threat. | Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            styles["Normal"],
        )
    )
    elements.append(Spacer(1, 12))

    summary_data = [
        ["Metric", "Value"],
        ["Registered Trusted Devices", str(trusted_count)],
        ["Unknown / Suspicious Devices", str(unknown_count)],
        ["Total Network Logs (Filtered)", str(len(logs))],
        ["Security Alerts (Filtered)", str(len(alerts))],
        ["Critical Alerts", str(sum(1 for a in alerts if a.severity == "critical"))],
        ["Correlated Incidents", str(len(incidents))],
        ["Resolved Incidents", str(sum(1 for i in incidents if i.status == "resolved"))],
    ]
    summary_table = Table(summary_data, colWidths=[260, 180])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#202725")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.append(summary_table)
    elements.append(Spacer(1, 16))

    elements.append(Paragraph("Correlated Security Incidents", styles["Heading2"]))
    if incidents:
        inc_rows = [["Incident Code", "Risk", "Status", "Affected IP", "Title"]]
        for inc in incidents[:20]:
            inc_rows.append([
                inc.incident_code,
                inc.risk_level.upper(),
                inc.status.upper(),
                inc.affected_ip or "N/A",
                inc.title[:48],
            ])
        inc_table = Table(inc_rows, colWidths=[95, 55, 70, 95, 195])
        inc_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#16A36A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.black),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        elements.append(inc_table)
    else:
        elements.append(Paragraph("No incidents match the selected filters.", styles["Normal"]))

    elements.append(Spacer(1, 14))
    elements.append(Paragraph("Recent Security Alerts", styles["Heading2"]))
    if alerts:
        al_rows = [["Alert Code", "Severity", "Method", "Source IP", "Title"]]
        for al in alerts[:25]:
            al_rows.append([
                al.alert_code,
                al.severity.upper(),
                al.detection_method,
                al.source_ip or "N/A",
                al.title[:46],
            ])
        al_table = Table(al_rows, colWidths=[95, 55, 80, 90, 190])
        al_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#202725")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        elements.append(al_table)
    else:
        elements.append(Paragraph("No alerts match the selected filters.", styles["Normal"]))

    doc.build(elements)
    pdf_bytes = buffer.getvalue()
    buffer.close()

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="netvigil_security_report.pdf"'},
    )
