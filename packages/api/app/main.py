# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.config import settings
from app.logging_config import configure_logging
from app.database import (
    assert_db_role_rls_safe,
    ensure_schema,
    setup_row_level_security,
)
from app.middleware.audit import AuditMiddleware
from app.middleware.csrf import CSRFMiddleware
from app.middleware.identity import IdentityMiddleware
from app.routers.metrics import MetricsMiddleware
from app.routers import (
    acn,
    api_keys,
    assets,
    audit,
    auth,
    bia,
    board_decisions,
    certificates,
    findings,
    governance,
    health,
    incident_monitor,
    incidents,
    metrics,
    notifications,
    organizations,
    remediation,
    reports,
    scans,
    schedules,
    vendors,
)
from app.routers import jwks as jwks_router
from app.mcp_server import router as mcp_router
from app.limiter import limiter

logger = logging.getLogger(__name__)

# Derive API_VERSION from the installed package metadata so it can never
# drift behind pyproject.toml again. The Round-2 audit caught the
# previous hardcoded literal lagging by three patch releases.
try:
    from importlib.metadata import version as _pkg_version

    API_VERSION = _pkg_version("nis2-api")
except Exception:
    API_VERSION = "0.0.0-dev"

# Defence in depth: applied unconditionally at the API.
# Caddy adds equivalent headers at the edge in production deployments.
#
# CSP note: the API only serves JSON — no scripts, styles, or embedded
# content ever. default-src 'none' is therefore maximally strict and
# causes no functional regressions. frame-ancestors 'none' is belt-and-
# suspenders alongside X-Frame-Options: DENY.
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=(), payment=()",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
}


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        return response


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(
        "NIS2 Platform API %s started (env=%s)", API_VERSION, settings.environment
    )
    # Bootstrap missing tables/columns on a fresh DB and heal any
    # additive schema drift on existing volumes. Alembic is the canonical
    # schema authority (revisions 001-009); ensure_schema() is an
    # intentional idempotent fallback so a bare docker compose up or
    # test container works without running alembic upgrade head first.
    try:
        await ensure_schema()
    except Exception:
        logger.exception(
            "ensure_schema failed — continuing; expect schema-drift errors"
        )
    # Idempotent failsafe: ensure tenant isolation is enforced at the
    # database layer too, not only by per-router WHERE clauses. If a
    # router ever forgets to filter by organization_id, RLS still
    # returns zero rows.
    #
    # Best-effort on purpose: a policy that cannot be (re)created — because the
    # runtime role lacks the privilege, or a concurrent boot won the race — is
    # not a reason to take the API down, since the policies are almost always
    # already in place from Alembic migration 002.
    try:
        await setup_row_level_security()
    except Exception:
        logger.exception("RLS setup failed — continuing with app-level isolation only")

    # FAIL CLOSED — deliberately NOT inside the try above.
    #
    # This used to be the last statement of setup_row_level_security(), which
    # meant the `except Exception` handler ate its RuntimeError and the API
    # booted anyway, logging a traceback nobody reads. The guard existed, was
    # tested, was documented, and had never once stopped a boot.
    #
    # Its whole purpose is to refuse to serve when the runtime Postgres role is
    # SUPERUSER or BYPASSRLS, because then every RLS policy is decorative and
    # multi-tenant isolation rests on application-layer org_id filters alone.
    # On a multi-client deployment — the use case this platform is sold for —
    # that is one forgotten WHERE clause away from cross-tenant data exposure.
    #
    # Escape hatch for operators who need to defer: RLS_SUPERUSER_OK=1.
    await assert_db_role_rls_safe()

    yield
    logger.info("NIS2 Platform API shutting down")


def _resolve_cors_origins() -> list[str]:
    if settings.cors_origins.strip():
        return [
            origin.strip()
            for origin in settings.cors_origins.split(",")
            if origin.strip()
        ]
    # In production, Settings._validate_runtime_config has already raised.
    # We only reach this branch in non-production environments.
    return ["http://localhost:3000", "http://localhost:8077"]


def create_app() -> FastAPI:
    # Before anything else: every log line from here on carries the request id.
    configure_logging()

    application = FastAPI(
        title="NIS2 Compliance Platform API",
        description="API for the NIS2 compliance scanning and reporting platform",
        version=API_VERSION,
        lifespan=lifespan,
    )

    application.state.limiter = limiter
    application.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    # Middleware order: the LAST add_middleware call is the OUTERMOST.
    # Request flow:  CORS → Identity → CSRF → Audit → SecurityHeaders → app
    # Response flow: app → SecurityHeaders → Audit → CSRF → Identity → CORS
    #
    # Identity sits outside Audit because Audit reads the contextvars it
    # populates. CSRF stays between Identity and Audit so 403s on missing
    # CSRF still produce an audit-log entry on retry success.
    application.add_middleware(SecurityHeadersMiddleware)
    # Outside SecurityHeaders and inside CORS: a request rejected by CSRF or by
    # a 401 is still a request, and an error rate that omits rejections is the
    # one an operator would most want during an incident.
    application.add_middleware(MetricsMiddleware)
    application.add_middleware(AuditMiddleware)
    application.add_middleware(CSRFMiddleware)
    application.add_middleware(IdentityMiddleware)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=_resolve_cors_origins(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-CSRF-Token",
            "X-Organization-Id",
        ],
    )

    application.include_router(auth.router, prefix="/api/v1")
    application.include_router(scans.router, prefix="/api/v1")
    application.include_router(findings.router, prefix="/api/v1")
    application.include_router(assets.router, prefix="/api/v1")
    application.include_router(organizations.router, prefix="/api/v1")
    application.include_router(health.router, prefix="/api/v1")
    # No /api/v1 prefix: Prometheus has been configured to scrape /metrics on
    # this service since the monitoring stack shipped, and that scrape job has
    # been failing ever since because nothing answered there.
    application.include_router(metrics.router, prefix="")
    application.include_router(reports.router, prefix="/api/v1")
    application.include_router(schedules.router, prefix="/api/v1")
    application.include_router(incidents.router, prefix="/api/v1")
    application.include_router(incident_monitor.router, prefix="/api/v1")
    application.include_router(notifications.router, prefix="/api/v1")
    application.include_router(governance.router, prefix="/api/v1")
    application.include_router(board_decisions.router, prefix="/api/v1")
    application.include_router(api_keys.router, prefix="/api/v1")
    application.include_router(audit.router, prefix="/api/v1")
    application.include_router(certificates.router, prefix="/api/v1")
    application.include_router(remediation.router, prefix="/api/v1")
    application.include_router(vendors.router, prefix="/api/v1")
    application.include_router(bia.router, prefix="/api/v1")
    application.include_router(acn.router, prefix="/api/v1")
    application.include_router(mcp_router, prefix="/api/v1")
    # JWKS at /.well-known/jwks.json — no /api/v1 prefix so external
    # verifiers can discover the public key at the standard well-known path.
    application.include_router(jwks_router.router, prefix="")

    return application


app = create_app()
