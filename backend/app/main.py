"""
ThreatMap Lite — FastAPI Application Entrypoint.
Module: ThreatMap Lite Application Backend
"""

import logging
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.config import APP_VERSION, CORS_ORIGINS, MAX_UPLOAD_SIZE_MB
from backend.app.security import RateLimitMiddleware
from sqlalchemy import inspect, text

from backend.app.database import Base, engine
from backend.app.services.retention import purge_expired_uploads
from backend.app.routers import behavior, reports

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

# Auto-create tables for SQLite / local development if not already present
Base.metadata.create_all(bind=engine)


def _ensure_ioc_provenance_columns() -> None:
    """Add IOC provenance columns to databases created before they existed."""
    columns = {column["name"] for column in inspect(engine).get_columns("iocs")}
    additions = {
        "raw_value": "ALTER TABLE iocs ADD COLUMN raw_value TEXT",
        "refanged": "ALTER TABLE iocs ADD COLUMN refanged BOOLEAN DEFAULT FALSE",
    }
    missing = [statement for name, statement in additions.items() if name not in columns]
    if missing:
        with engine.begin() as connection:
            for statement in missing:
                connection.execute(text(statement))


_ensure_ioc_provenance_columns()

# Enforce the upload retention TTL at startup (also swept after uploads)
purge_expired_uploads()

app = FastAPI(
    title="ThreatMap Lite API",
    description="Deterministic PDF & IOC Intelligence and Threat Extraction API",
    version=APP_VERSION,
)

# Configure CORS for local React/Vite development
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type"],
)

app.add_middleware(RateLimitMiddleware)

# Register routers
app.include_router(reports.router)
app.include_router(behavior.router)


@app.get("/health", tags=["system"])
def health_check():
    """System health check endpoint."""
    return {
        "status": "ok",
        "service": "threatmap-lite-backend",
        "version": APP_VERSION,
        "max_upload_mb": MAX_UPLOAD_SIZE_MB,
    }
