from sqlalchemy.orm import Session
from app.models.models import Employee, User
from app.security.auth import hash_password


def ensure_seed_users(db: Session) -> None:
    """Create default Admin and Employee accounts idempotently if missing."""
    existing_admin = db.query(User).filter(User.employee_id == "NV-ADM-001").first()
    if not existing_admin:
        admin_user = User(
            employee_id="NV-ADM-001",
            username="admin.chen",
            email="admin@netvigil.local",
            full_name="Elena Chen",
            password_hash=hash_password("NetVigil@Admin2026"),
            role="admin",
            is_active=True,
            otp_enabled=False,
        )
        db.add(admin_user)
        db.flush()
        db.add(
            Employee(
                user_id=admin_user.id,
                employee_code="NV-ADM-001",
                department="Information Security",
                job_title="Security Administrator",
                phone="+1-555-0140",
                status="active",
            )
        )

    existing_emp1 = db.query(User).filter(User.employee_id == "NV-EMP-104").first()
    if not existing_emp1:
        emp1 = User(
            employee_id="NV-EMP-104",
            username="m.patel",
            email="m.patel@netvigil.local",
            full_name="Marcus Patel",
            password_hash=hash_password("NetVigil@Emp2026"),
            role="employee",
            is_active=True,
            otp_enabled=False,
        )
        db.add(emp1)
        db.flush()
        db.add(
            Employee(
                user_id=emp1.id,
                employee_code="NV-EMP-104",
                department="Finance & Accounting",
                job_title="Financial Analyst",
                phone="+1-555-0144",
                status="active",
            )
        )

    existing_emp2 = db.query(User).filter(User.employee_id == "NV-EMP-108").first()
    if not existing_emp2:
        emp2 = User(
            employee_id="NV-EMP-108",
            username="s.okafor",
            email="s.okafor@netvigil.local",
            full_name="Sophia Okafor",
            password_hash=hash_password("NetVigil@Emp2026"),
            role="employee",
            is_active=True,
            otp_enabled=False,
        )
        db.add(emp2)
        db.flush()
        db.add(
            Employee(
                user_id=emp2.id,
                employee_code="NV-EMP-108",
                department="Operations",
                job_title="Operations Lead",
                phone="+1-555-0148",
                status="active",
            )
        )

    db.commit()
