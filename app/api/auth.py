from datetime import datetime, timedelta, timezone
from typing import List
import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.config import settings
from app.database.session import get_db
from app.models.models import Employee, LoginAttempt, User
from app.schemas.auth import (
    EmployeeCreateRequest,
    EmployeeOut,
    ForgotPasswordRequest,
    LoginAttemptOut,
    LoginRequest,
    LoginResponse,
    OtpSetupResponse,
    OtpVerifyRequest,
    ResetPasswordRequest,
    UserOut,
)
from app.security.auth import (
    compute_sha256,
    create_access_token,
    generate_otp_secret,
    generate_reset_token,
    get_current_user,
    get_otp_provisioning_uri,
    hash_password,
    require_admin,
    verify_otp_code,
    verify_password,
)
from app.services.audit import record_audit_log

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


def _to_user_out(user: User) -> UserOut:
    return UserOut(
        id=user.id,
        employee_id=user.employee_id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        is_active=user.is_active,
        otp_enabled=user.otp_enabled,
        failed_attempts=user.failed_attempts,
        locked_until=user.locked_until,
        last_login_at=user.last_login_at,
        department=user.employee_profile.department if user.employee_profile else None,
        job_title=user.employee_profile.job_title if user.employee_profile else None,
    )


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _record_login_attempt(
    db: Session,
    *,
    user: User | None,
    identifier: str,
    employee_id_input: str,
    portal: str,
    ip_address: str,
    success: bool,
    failure_reason: str | None = None,
):
    attempt = LoginAttempt(
        user_id=user.id if user else None,
        identifier=identifier,
        employee_id_input=employee_id_input,
        login_portal=portal,
        ip_address=ip_address,
        success=success,
        failure_reason=failure_reason,
    )
    db.add(attempt)
    db.commit()


@router.post("/login", response_model=LoginResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    ip_address = _client_ip(request)
    identifier = payload.identifier.strip().lower()
    emp_id = payload.employee_id.strip().upper()
    now = datetime.now(timezone.utc)

    user = (
        db.query(User)
        .filter(
            User.employee_id == emp_id,
            or_(User.username.ilike(identifier), User.email.ilike(identifier)),
        )
        .first()
    )

    if not user:
        _record_login_attempt(
            db,
            user=None,
            identifier=identifier,
            employee_id_input=emp_id,
            portal=payload.portal,
            ip_address=ip_address,
            success=False,
            failure_reason="Unknown employee ID or username/email",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Employee ID, username/email, or password.",
        )

    if not user.is_active:
        _record_login_attempt(
            db,
            user=user,
            identifier=identifier,
            employee_id_input=emp_id,
            portal=payload.portal,
            ip_address=ip_address,
            success=False,
            failure_reason="Account disabled",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled.")

    locked_until = _as_utc(user.locked_until)
    if locked_until and locked_until > now:
        remaining = int((locked_until - now).total_seconds() // 60) + 1
        _record_login_attempt(
            db,
            user=user,
            identifier=identifier,
            employee_id_input=emp_id,
            portal=payload.portal,
            ip_address=ip_address,
            success=False,
            failure_reason="Account temporarily locked",
        )
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail=f"Account temporarily locked due to repeated failed attempts. Try again in {remaining} minute(s) or contact an administrator.",
        )

    if user.role != payload.portal:
        _record_login_attempt(
            db,
            user=user,
            identifier=identifier,
            employee_id_input=emp_id,
            portal=payload.portal,
            ip_address=ip_address,
            success=False,
            failure_reason=f"Portal role mismatch: account is '{user.role}', tried '{payload.portal}' portal",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Access denied on {payload.portal.title()} Portal. Please use the {user.role.title()} Login tab.",
        )

    if not verify_password(payload.password, user.password_hash):
        user.failed_attempts += 1
        reason = "Invalid password"
        if user.failed_attempts >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
            user.locked_until = now + timedelta(minutes=settings.ACCOUNT_LOCKOUT_MINUTES)
            reason = f"Account locked after {user.failed_attempts} failed attempts"
        db.commit()

        _record_login_attempt(
            db,
            user=user,
            identifier=identifier,
            employee_id_input=emp_id,
            portal=payload.portal,
            ip_address=ip_address,
            success=False,
            failure_reason=reason,
        )

        if user.locked_until and _as_utc(user.locked_until) > now:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail=f"Maximum failed attempts ({settings.MAX_FAILED_LOGIN_ATTEMPTS}) reached. Account locked for {settings.ACCOUNT_LOCKOUT_MINUTES} minutes.",
            )
        attempts_left = settings.MAX_FAILED_LOGIN_ATTEMPTS - user.failed_attempts
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid credentials. {attempts_left} attempt(s) remaining before temporary lockout.",
        )

    if user.otp_enabled:
        if not payload.otp_code:
            return LoginResponse(
                requires_otp=True,
                message="Password verified. Enter the 6-digit OTP code from your authenticator.",
            )
        if not verify_otp_code(user.otp_secret or "", payload.otp_code):
            user.failed_attempts += 1
            if user.failed_attempts >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
                user.locked_until = now + timedelta(minutes=settings.ACCOUNT_LOCKOUT_MINUTES)
            db.commit()
            _record_login_attempt(
                db,
                user=user,
                identifier=identifier,
                employee_id_input=emp_id,
                portal=payload.portal,
                ip_address=ip_address,
                success=False,
                failure_reason="Invalid OTP verification code",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired OTP verification code.",
            )

    user.failed_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    db.commit()
    db.refresh(user)

    _record_login_attempt(
        db,
        user=user,
        identifier=identifier,
        employee_id_input=emp_id,
        portal=payload.portal,
        ip_address=ip_address,
        success=True,
    )
    record_audit_log(
        db,
        user_id=user.id,
        actor_name=user.full_name,
        actor_role=user.role,
        action="USER_LOGIN",
        resource_type="auth",
        resource_id=user.employee_id,
        details=f"Authenticated via {payload.portal} portal",
        ip_address=ip_address,
    )

    token = create_access_token(user)
    return LoginResponse(
        requires_otp=False,
        access_token=token,
        user=_to_user_out(user),
        message="Authentication successful.",
    )


@router.post("/logout")
def logout(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    record_audit_log(
        db,
        user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role,
        action="USER_LOGOUT",
        resource_type="auth",
        resource_id=current_user.employee_id,
        details="User signed out of session",
        ip_address=_client_ip(request),
    )
    return {"message": "Session closed cleanly."}


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)):
    return _to_user_out(current_user)


@router.post("/forgot-password")
def forgot_password(payload: ForgotPasswordRequest, request: Request, db: Session = Depends(get_db)):
    emp_id = payload.employee_id.strip().upper()
    user = (
        db.query(User)
        .filter(
            User.employee_id == emp_id,
            User.email.ilike(payload.email.strip()),
            User.role == payload.portal,
        )
        .first()
    )
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No matching account found for that portal, Employee ID, and email.",
        )

    raw_token = generate_reset_token()
    user.reset_token_hash = compute_sha256(raw_token)
    user.reset_token_expires = datetime.now(timezone.utc) + timedelta(minutes=15)
    db.commit()

    record_audit_log(
        db,
        user_id=user.id,
        actor_name=user.full_name,
        actor_role=user.role,
        action="PASSWORD_RESET_REQUESTED",
        resource_type="auth",
        resource_id=user.employee_id,
        details="Time-limited password reset token issued (15m TTL)",
        ip_address=_client_ip(request),
    )

    return {
        "message": "Password reset token issued (valid for 15 minutes). No external SMTP server is configured in local mode, so the verification token is shown below for local recovery.",
        "delivery_mode": "local_demo_mode",
        "demo_reset_token": raw_token,
    }


@router.post("/reset-password")
def reset_password(payload: ResetPasswordRequest, request: Request, db: Session = Depends(get_db)):
    emp_id = payload.employee_id.strip().upper()
    user = (
        db.query(User)
        .filter(User.employee_id == emp_id, User.email.ilike(payload.email.strip()))
        .first()
    )
    if not user or not user.reset_token_hash:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or inactive reset request.")

    expires = _as_utc(user.reset_token_expires)
    if not expires or expires < datetime.now(timezone.utc):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Reset token has expired.")

    if compute_sha256(payload.reset_token.strip()) != user.reset_token_hash:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid reset token.")

    user.password_hash = hash_password(payload.new_password)
    user.reset_token_hash = None
    user.reset_token_expires = None
    user.failed_attempts = 0
    user.locked_until = None
    db.commit()

    record_audit_log(
        db,
        user_id=user.id,
        actor_name=user.full_name,
        actor_role=user.role,
        action="PASSWORD_RESET_COMPLETED",
        resource_type="auth",
        resource_id=user.employee_id,
        details="Password updated via verified reset token",
        ip_address=_client_ip(request),
    )
    return {"message": "Password updated successfully. You may now sign in."}


@router.get("/otp/setup", response_model=OtpSetupResponse)
def setup_otp(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not current_user.otp_secret:
        current_user.otp_secret = generate_otp_secret()
        db.commit()
    secret = current_user.otp_secret
    return OtpSetupResponse(
        secret=secret,
        provisioning_uri=get_otp_provisioning_uri(secret, current_user.email),
        current_demo_code=pyotp.TOTP(secret).now(),
    )


@router.post("/otp/verify-enable")
def verify_enable_otp(
    payload: OtpVerifyRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not current_user.otp_secret:
        raise HTTPException(status_code=400, detail="Initialize OTP setup first.")
    if not verify_otp_code(current_user.otp_secret, payload.otp_code):
        raise HTTPException(status_code=400, detail="Invalid OTP code. Check your authenticator clock.")
    current_user.otp_enabled = True
    db.commit()
    record_audit_log(
        db,
        user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role,
        action="OTP_ENABLED",
        resource_type="auth",
        resource_id=current_user.employee_id,
        details="Two-step TOTP verification enabled",
        ip_address=_client_ip(request),
    )
    return {"otp_enabled": True, "message": "Two-factor OTP verification enabled."}


@router.post("/otp/disable")
def disable_otp(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    current_user.otp_enabled = False
    db.commit()
    record_audit_log(
        db,
        user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role,
        action="OTP_DISABLED",
        resource_type="auth",
        resource_id=current_user.employee_id,
        details="Two-step TOTP verification disabled",
        ip_address=_client_ip(request),
    )
    return {"otp_enabled": False, "message": "Two-factor OTP verification disabled."}


@router.get("/login-attempts", response_model=List[LoginAttemptOut])
def list_login_attempts(
    limit: int = 40,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(LoginAttempt)
    if current_user.role != "admin":
        q = q.filter(
            or_(
                LoginAttempt.user_id == current_user.id,
                LoginAttempt.employee_id_input == current_user.employee_id,
            )
        )
    return q.order_by(LoginAttempt.attempted_at.desc()).limit(min(limit, 100)).all()


@router.get("/employees", response_model=List[EmployeeOut])
def list_employees(
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    rows = db.query(Employee).join(User, Employee.user_id == User.id).order_by(Employee.id.asc()).all()
    return [
        EmployeeOut(
            id=emp.id,
            user_id=emp.user.id,
            employee_code=emp.employee_code,
            username=emp.user.username,
            email=emp.user.email,
            full_name=emp.user.full_name,
            role=emp.user.role,
            department=emp.department,
            job_title=emp.job_title,
            phone=emp.phone,
            status=emp.status,
            is_active=emp.user.is_active,
            otp_enabled=emp.user.otp_enabled,
            failed_attempts=emp.user.failed_attempts,
            locked_until=emp.user.locked_until,
            last_login_at=emp.user.last_login_at,
        )
        for emp in rows
    ]


@router.post("/employees", response_model=EmployeeOut, status_code=status.HTTP_201_CREATED)
def create_employee(
    payload: EmployeeCreateRequest,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    emp_id = payload.employee_id.strip().upper()
    existing = (
        db.query(User)
        .filter(
            or_(
                User.employee_id == emp_id,
                User.username.ilike(payload.username.strip()),
                User.email.ilike(payload.email.strip()),
            )
        )
        .first()
    )
    if existing:
        raise HTTPException(status_code=409, detail="Employee ID, username, or email already exists.")

    user = User(
        employee_id=emp_id,
        username=payload.username.strip().lower(),
        email=payload.email.strip().lower(),
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    db.flush()

    emp = Employee(
        user_id=user.id,
        employee_code=emp_id,
        department=payload.department.strip(),
        job_title=payload.job_title.strip(),
        phone=payload.phone,
        status="active",
    )
    db.add(emp)
    db.commit()
    db.refresh(user)
    db.refresh(emp)

    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="EMPLOYEE_CREATED",
        resource_type="employee",
        resource_id=emp_id,
        details=f"Created {payload.role} account for {user.full_name}",
        ip_address=_client_ip(request),
    )

    return EmployeeOut(
        id=emp.id,
        user_id=user.id,
        employee_code=emp.employee_code,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        department=emp.department,
        job_title=emp.job_title,
        phone=emp.phone,
        status=emp.status,
        is_active=user.is_active,
        otp_enabled=user.otp_enabled,
        failed_attempts=user.failed_attempts,
        locked_until=user.locked_until,
        last_login_at=user.last_login_at,
    )


@router.patch("/employees/{employee_record_id}/unlock")
def unlock_employee(
    employee_record_id: int,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    emp = db.query(Employee).filter(Employee.id == employee_record_id).first()
    if not emp:
        raise HTTPException(status_code=404, detail="Employee record not found.")
    emp.user.failed_attempts = 0
    emp.user.locked_until = None
    db.commit()
    record_audit_log(
        db,
        user_id=admin_user.id,
        actor_name=admin_user.full_name,
        actor_role=admin_user.role,
        action="ACCOUNT_UNLOCKED",
        resource_type="employee",
        resource_id=emp.employee_code,
        details=f"Cleared lockout for {emp.user.full_name}",
        ip_address=_client_ip(request),
    )
    return {"message": f"Account {emp.employee_code} unlocked."}
