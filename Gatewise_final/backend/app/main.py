from contextlib import asynccontextmanager

import logging

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.database import SessionLocal, check_db_connection, engine, init_db
from app.routes.ai import router as ai_router
from app.services.user_service import seed_default_workspace
from app.routes.approvals import router as approvals_router
from app.routes.audit import router as audit_router
from app.routes.dashboard import router as dashboard_router
from app.routes.documents import router as documents_router
from app.routes.email import router as email_router
from app.routes.events import router as events_router
from app.routes.health import router as health_router
from app.routes.honeytrap import router as honeytrap_router
from app.routes.incidents import router as incidents_router
from app.routes.policies import router as policies_router
from app.routes.security import router as security_router
from app.routes.settings import router as settings_router
from app.routes.simulator import router as simulator_router
from app.security.honeytoken_service import seed_default_honeytokens
from app.security.policy_engine import seed_default_policies
from app.services.audit_service import log_audit_event
from app.services.ollama_service import close_ollama_client
from app.services.settings_service import seed_default_settings
from app.services.simulator_service import seed_default_scenarios

logger = logging.getLogger("gatewise.main")


def _validate_runtime_security_config() -> None:
    is_prod = settings.app_env.strip().lower() == "production"
    default_hmac = "gatewise-local-honeytrap-dev-hmac-key"
    if settings.honeytrap_hmac_key == default_hmac:
        msg = "HONEYTRAP_HMAC_KEY is using the default development key; set a strong secret in .env."
        if is_prod:
            raise RuntimeError(msg)
        logger.warning(msg)
    if is_prod and not settings.auth_secret_key.strip():
        raise RuntimeError("AUTH_SECRET_KEY must be configured in production mode.")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _validate_runtime_security_config()
    init_db()
    if not check_db_connection():
        raise RuntimeError("GATEWISE failed to verify SQLite database connectivity on startup.")
    db = SessionLocal()
    try:
        seed_default_policies(db)
        seed_default_workspace(db)
        seed_default_settings(db)
        seed_default_scenarios(db)
        seed_default_honeytokens(db)
        log_audit_event(
            db=db,
            event_type="BACKEND_STARTED",
            event_category="SYSTEM",
            severity="INFO",
            description="GATEWISE FastAPI backend started and SQLite database initialized.",
            source="system",
            decision="NOT_APPLICABLE",
            execution_status="NOT_EXECUTED",
            commit=True,
        )
    finally:
        db.close()
    try:
        yield
    finally:
        await close_ollama_client()
        engine.dispose()


app = FastAPI(
    title="GATEWISE API",
    description="Live Security Guard API for AI Assistants and Tools",
    version="0.4.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-User-Id", "Accept"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Cache-Control", "no-store")
    return response

app.include_router(health_router, prefix="/api")
app.include_router(events_router, prefix="/api")
app.include_router(security_router, prefix="/api")
app.include_router(ai_router, prefix="/api")
app.include_router(approvals_router, prefix="/api")
app.include_router(email_router, prefix="/api")
app.include_router(audit_router, prefix="/api")
app.include_router(policies_router, prefix="/api")
app.include_router(dashboard_router, prefix="/api")
app.include_router(documents_router, prefix="/api")
app.include_router(honeytrap_router, prefix="/api")
app.include_router(incidents_router, prefix="/api")
app.include_router(simulator_router, prefix="/api")
app.include_router(settings_router, prefix="/api")
