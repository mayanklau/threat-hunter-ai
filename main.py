"""
TEPES - Threat Hunter AI Platform
Main FastAPI application entry point.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from src.api.middleware import RequestLoggingMiddleware, APIKeyAuthMiddleware
from src.api.routes import hunt, attack
from src.core.config import get_settings
from src.core.logging_config import setup_logging, get_logger
from src.services.mitre_attack import get_mitre_service
from src.services.sigma_rules import get_sigma_service
from src.services.threat_intel import get_threat_intel_service
from src.services.playbook_manager import get_playbook_manager
from src.services.vector_store import get_vector_store

logger = get_logger(__name__)


async def initialize_services():
    """Load all data sources into memory and vector store."""
    settings = get_settings()
    logger.info("Initializing TEPES services...")

    # Initialize vector store
    vs = get_vector_store()
    logger.info("Vector store initialized", provider="chromadb")

    # Load MITRE ATT&CK data
    try:
        mitre = get_mitre_service()
        count = mitre.load_data()
        logger.info("MITRE ATT&CK loaded", technique_count=count)
    except Exception as e:
        logger.warning("MITRE ATT&CK data not found - run ingestion first", error=str(e))

    # Load Sigma rules
    try:
        sigma = get_sigma_service()
        count = sigma.load_rules()
        logger.info("Sigma rules loaded", rule_count=count)
    except Exception as e:
        logger.warning("Sigma rules not found - run ingestion first", error=str(e))

    # Load threat intel
    try:
        ti = get_threat_intel_service()
        count = ti.load_feeds()
        logger.info("Threat intel loaded", feed_count=count)
    except Exception as e:
        logger.warning("Threat intel feeds not found - run ingestion first", error=str(e))

    # Load playbooks
    try:
        pm = get_playbook_manager()
        count = pm.load_playbooks()
        logger.info("IR playbooks loaded", playbook_count=count)
    except Exception as e:
        logger.warning("Playbooks not found - run ingestion first", error=str(e))

    logger.info("TEPES initialization complete")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan - startup and shutdown."""
    setup_logging()
    await initialize_services()
    yield
    logger.info("TEPES shutting down")


app = FastAPI(
    title="TEPES - Threat Hunter AI",
    description=(
        "Enterprise AI-powered threat hunting platform combining MITRE ATT&CK, "
        "Sigma rules, Elasticsearch queries, threat intelligence, and LLM analysis "
        "to generate comprehensive hunting plans in seconds."
    ),
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# --- Middleware ---
settings = get_settings()

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins if hasattr(settings, "cors_origins") else ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(RequestLoggingMiddleware)

if settings.api_key:
    app.add_middleware(APIKeyAuthMiddleware)

# --- Routes ---
app.include_router(hunt.router, prefix="/api/v1")
app.include_router(attack.router, prefix="/api/v1")


@app.get("/", tags=["Health"])
async def root():
    return {
        "name": "TEPES - Threat Hunter AI",
        "version": "1.0.0",
        "status": "operational",
        "docs": "/docs",
    }


@app.get("/health", tags=["Health"])
async def health_check():
    """Health check endpoint for container orchestration."""
    checks = {}
    try:
        vs = get_vector_store()
        checks["vector_store"] = "ok"
    except Exception:
        checks["vector_store"] = "degraded"

    try:
        mitre = get_mitre_service()
        checks["mitre_attack"] = "ok" if mitre.technique_count > 0 else "no_data"
    except Exception:
        checks["mitre_attack"] = "unavailable"

    overall = "healthy" if all(v == "ok" for v in checks.values()) else "degraded"
    return {"status": overall, "checks": checks}


if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info",
    )
