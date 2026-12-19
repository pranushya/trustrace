from sqlalchemy.orm import Session

from app.database.session import Base, SessionLocal, engine
from app.database.seed import ensure_seed_users
from app.services.demo_seeder import seed_demo_environment


def init_db() -> None:
    """Create SQLite schema and ensure baseline seed & demo records exist."""
    from app.models import models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    db: Session = SessionLocal()
    try:
        ensure_seed_users(db)
        seed_demo_environment(db, force_reset=False)
    finally:
        db.close()
