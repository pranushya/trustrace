from datetime import datetime
from typing import Literal, Optional
from pydantic import BaseModel, ConfigDict, Field

EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"


class LoginRequest(BaseModel):
    portal: Literal["admin", "employee"]
    employee_id: str = Field(..., min_length=3, max_length=32)
    identifier: str = Field(..., min_length=2, max_length=128)
    password: str = Field(..., min_length=4, max_length=128)
    otp_code: Optional[str] = Field(default=None, max_length=12)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    employee_id: str
    username: str
    email: str
    full_name: str
    role: str
    is_active: bool
    otp_enabled: bool
    failed_attempts: int
    locked_until: Optional[datetime] = None
    last_login_at: Optional[datetime] = None
    department: Optional[str] = None
    job_title: Optional[str] = None


class LoginResponse(BaseModel):
    requires_otp: bool = False
    access_token: Optional[str] = None
    token_type: str = "bearer"
    user: Optional[UserOut] = None
    message: str


class ForgotPasswordRequest(BaseModel):
    portal: Literal["admin", "employee"]
    employee_id: str = Field(..., min_length=3, max_length=32)
    email: str = Field(..., pattern=EMAIL_PATTERN, max_length=128)


class ResetPasswordRequest(BaseModel):
    employee_id: str = Field(..., min_length=3, max_length=32)
    email: str = Field(..., pattern=EMAIL_PATTERN, max_length=128)
    reset_token: str = Field(..., min_length=6, max_length=64)
    new_password: str = Field(..., min_length=8, max_length=128)


class OtpSetupResponse(BaseModel):
    secret: str
    provisioning_uri: str
    current_demo_code: str


class OtpVerifyRequest(BaseModel):
    otp_code: str = Field(..., min_length=6, max_length=8)


class EmployeeCreateRequest(BaseModel):
    employee_id: str = Field(..., min_length=3, max_length=32)
    username: str = Field(..., min_length=3, max_length=64)
    email: str = Field(..., pattern=EMAIL_PATTERN, max_length=128)
    full_name: str = Field(..., min_length=2, max_length=128)
    password: str = Field(..., min_length=8, max_length=128)
    role: Literal["admin", "employee"] = "employee"
    department: str = Field(default="Operations", max_length=64)
    job_title: str = Field(default="Staff Member", max_length=64)
    phone: Optional[str] = Field(default=None, max_length=32)


class EmployeeOut(BaseModel):
    id: int
    user_id: int
    employee_code: str
    username: str
    email: str
    full_name: str
    role: str
    department: str
    job_title: str
    phone: Optional[str] = None
    status: str
    is_active: bool
    otp_enabled: bool
    failed_attempts: int
    locked_until: Optional[datetime] = None
    last_login_at: Optional[datetime] = None


class LoginAttemptOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    identifier: str
    employee_id_input: Optional[str] = None
    login_portal: str
    ip_address: str
    success: bool
    failure_reason: Optional[str] = None
    attempted_at: datetime
