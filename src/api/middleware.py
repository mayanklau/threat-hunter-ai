"""
API middleware for authentication, rate limiting, and request logging.
"""

from __future__ import annotations

import time
from typing import Optional

from fastapi import FastAPI, Request, Response, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware

from src.core.config import get_settings
from src.core.logging_config import get_logger

logger = get_logger(__name__)


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """Log all incoming requests with timing."""

    async def dispatch(self, request: Request, call_next):
        start = time.time()
        response = await call_next(request)
        duration = time.time() - start

        logger.info(
            "request_completed",
            method=request.method,
            path=request.url.path,
            status=response.status_code,
            duration_ms=round(duration * 1000, 2),
            client=request.client.host if request.client else "unknown",
        )
        response.headers["X-Process-Time"] = str(round(duration * 1000, 2))
        return response


class APIKeyMiddleware(BaseHTTPMiddleware):
    """Validate API key if authentication is enabled."""

    async def dispatch(self, request: Request, call_next):
        settings = get_settings()
        if not settings.api_auth_enabled:
            return await call_next(request)

        # Skip auth for health and docs endpoints
        skip_paths = {"/api/v1/health", "/docs", "/redoc", "/openapi.json"}
        if request.url.path in skip_paths:
            return await call_next(request)

        api_key = request.headers.get("X-API-Key", "")
        if api_key != settings.api_key:
            raise HTTPException(status_code=401, detail="Invalid API key")

        return await call_next(request)


def setup_middleware(app: FastAPI) -> None:
    """Configure all middleware for the FastAPI application."""
    # CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Request logging
    app.add_middleware(RequestLoggingMiddleware)

    # API key auth
    app.add_middleware(APIKeyMiddleware)
