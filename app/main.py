from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.auth import router as auth_router
from app.api.business import router as business_router
from app.api.evidence import router as evidence_router
from app.api.incidents import router as incidents_router
from app.api.intruders import router as intruders_router
from app.api.monitoring import router as monitoring_router
from app.api.reports import router as reports_router
from app.api.response import router as response_router
from app.api.system import router as system_router
from app.api.threats import router as threats_router
from app.config import settings
from app.database.init_db import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    description=settings.APP_TAGLINE,
    version=settings.APP_VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(system_router)
app.include_router(business_router)
app.include_router(monitoring_router)
app.include_router(intruders_router)
app.include_router(threats_router)
app.include_router(incidents_router)
app.include_router(response_router)
app.include_router(evidence_router)
app.include_router(reports_router)


@app.get("/api/health")
def health_check():
    return {
        "status": "ok",
        "service": settings.APP_NAME,
        "tagline": settings.APP_TAGLINE,
        "version": settings.APP_VERSION,
    }
