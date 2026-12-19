import os
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    APP_NAME: str = "NETVIGIL"
    APP_TAGLINE: str = "Watch Every Connection. Detect Every Threat."
    APP_VERSION: str = "1.0.0"

    BASE_DIR: str = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    DATABASE_URL: str = f"sqlite:///{os.path.join(BASE_DIR, 'netvigil.db')}"

    JWT_SECRET_KEY: str = os.environ.get(
        "NETVIGIL_JWT_SECRET",
        "netvigil-enterprise-dev-secret-key-change-in-production-9f4c2a1b8e",
    )
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480

    MAX_FAILED_LOGIN_ATTEMPTS: int = 5
    ACCOUNT_LOCKOUT_MINUTES: int = 15

    # Network control integration (disabled unless an authorized controller is connected)
    AUTHORIZED_NETWORK_CONTROL_ENABLED: bool = False
    NETWORK_CONTROL_PROVIDER: str = "none"

    CORS_ORIGINS: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]


settings = Settings()
