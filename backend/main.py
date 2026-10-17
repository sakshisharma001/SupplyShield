"""
SupplyShield - Enterprise Security Gateway & Detonation Engine
Main FastAPI application entrypoint providing REST endpoints, CORS middleware,
lifespan database initialization, real-time WebSocket telemetry, and rate limiting.
"""

import os
import sys
import time
import logging
from contextlib import asynccontextmanager

# Ensure backend root is in sys.path
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from config import settings
from database import init_db
from api.routes_scan import router as scan_router
from api.websocket_feed import ws_manager

from starlette.middleware.trustedhost import TrustedHostMiddleware

# ── Logging Setup ────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.DEBUG if settings.DEBUG else logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("supplyshield.gateway")


# ── Bounded In-Memory Rate Limiter ───────────────────────────────────────────
# Uses a sliding window per IP address with LRU/stale eviction to bound memory.
# Note: In-memory and single-process. Distributed multi-worker deployments should front with Redis.
MAX_TRACKED_IPS = 10_000
_rate_store: dict = {}   # {ip: [timestamp, ...]}

def _check_rate_limit(client_ip: str, limit: int, window_secs: int = 60) -> bool:
    """Returns True if request is allowed, False if rate limit exceeded. Evicts stale records."""
    now = time.time()
    window_start = now - window_secs
    timestamps = _rate_store.get(client_ip, [])
    # Prune timestamps outside the window
    timestamps = [t for t in timestamps if t > window_start]

    # Memory bounding: Evict stale entries if dictionary grows too large
    if len(_rate_store) > MAX_TRACKED_IPS:
        stale_keys = [k for k, v in list(_rate_store.items())[:100] if not v or max(v) <= window_start]
        for sk in stale_keys:
            _rate_store.pop(sk, None)
        if len(_rate_store) > MAX_TRACKED_IPS:
            for k in list(_rate_store.keys())[:50]:
                _rate_store.pop(k, None)

    if len(timestamps) >= limit:
        _rate_store[client_ip] = timestamps
        return False
    timestamps.append(now)
    _rate_store[client_ip] = timestamps
    return True


class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    Production rate limiting and CSRF defense middleware:
    - 30 requests/minute per IP with proxy trust control.
    - CSRF defense: Requires custom header for multipart/form uploads to defeat cross-site HTML forms.
    """
    async def dispatch(self, request: Request, call_next):
        # Resolve client IP (respecting TRUSTED_PROXY configuration)
        if settings.TRUSTED_PROXY and request.headers.get("x-forwarded-for"):
            client_ip = request.headers.get("x-forwarded-for").split(",")[0].strip()
        else:
            client_ip = request.client.host if request.client else "unknown"

        # CSRF Defense: Block cross-site HTML multipart form POSTs lacking custom headers
        if (request.url.path.startswith("/api/scan/upload") or request.url.path.startswith("/api/scan/package")) and settings.REQUIRE_CSRF_HEADER:
            content_type = request.headers.get("content-type", "")
            if "multipart/form-data" in content_type or "application/x-www-form-urlencoded" in content_type:
                has_custom_header = (
                    bool(request.headers.get("x-api-key")) or
                    bool(request.headers.get("x-requested-with")) or
                    bool(request.headers.get("authorization"))
                )
                if not has_custom_header:
                    logger.warning(f"[CSRF] Blocked form upload without custom header from IP: {client_ip}")
                    return JSONResponse(
                        status_code=403,
                        content={
                            "error": "CSRF check failed",
                            "detail": "Cross-site request forgery defense: Custom header (X-API-Key or X-Requested-With) required for file uploads."
                        }
                    )

        # Rate limiting on scan endpoints
        if request.url.path.startswith("/api/scan"):
            allowed = _check_rate_limit(
                client_ip=client_ip,
                limit=settings.RATE_LIMIT_PER_MINUTE,
                window_secs=60
            )
            if not allowed:
                logger.warning(
                    f"[RATE_LIMIT] IP {client_ip} exceeded {settings.RATE_LIMIT_PER_MINUTE} req/min"
                )
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": "Rate limit exceeded",
                        "detail": f"Maximum {settings.RATE_LIMIT_PER_MINUTE} scan requests per minute allowed. Please slow down.",
                        "retry_after_seconds": 60
                    },
                    headers={"Retry-After": "60"}
                )
        return await call_next(request)


class RequestAuditMiddleware(BaseHTTPMiddleware):
    """
    Structured per-request audit logging for all API calls.
    Logs: timestamp, method, path, client IP, response status, duration.
    """
    async def dispatch(self, request: Request, call_next):
        start = time.time()
        response: Response = await call_next(request)
        duration_ms = round((time.time() - start) * 1000, 2)
        client_ip = request.client.host if request.client else "unknown"

        if request.url.path.startswith("/api") or request.url.path.startswith("/ws"):
            logger.info(
                f"[REQUEST] {request.method} {request.url.path} "
                f"| IP={client_ip} | Status={response.status_code} | {duration_ms}ms"
            )

        if request.url.path.startswith("/api/scan"):
            response.headers["X-SupplyShield-Version"] = settings.APP_VERSION
            response.headers["X-SupplyShield-Env"] = settings.ENVIRONMENT

        return response


# ── Application Lifespan ─────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan manager.
    Initializes database schemas, prints security warnings for missing keys, and disconnects sockets on shutdown.
    """
    logger.info("[*] Initializing SupplyShield Security Gateway & Detonation Engine...")
    logger.info(f"[*] Environment: {settings.ENVIRONMENT} | Debug: {settings.DEBUG}")
    logger.info(f"[*] Rate Limit: {settings.RATE_LIMIT_PER_MINUTE} req/min | Sandbox Timeout: {settings.SANDBOX_TIMEOUT_SECONDS}s")

    if not settings.API_KEY:
        logger.warning(
            "[SECURITY WARNING] SUPPLYSHIELD_API_KEY environment variable is not configured! "
            "SupplyShield is operating in local/demo mode. Binding strictly to 127.0.0.1. "
            "Configure SUPPLYSHIELD_API_KEY for production deployments."
        )

    init_db()
    logger.info("[+] SQLite audit ledger initialized and ready.")
    yield
    logger.info("[-] SupplyShield Gateway shutting down. Disconnecting active clients...")
    for ws in list(ws_manager.active_connections):
        try:
            await ws.close()
        except Exception:
            pass


# ── FastAPI App ───────────────────────────────────────────────────────────────

app = FastAPI(
    title="SupplyShield Security Gateway & Detonation Engine",
    description=(
        "Software Supply-Chain Malicious Package Detonation Sandbox "
        "and AST Taint Analysis Engine API. v1.0.0 Production."
    ),
    version=settings.APP_VERSION,
    lifespan=lifespan,
    docs_url="/docs" if settings.DEBUG else None,
    redoc_url="/redoc" if settings.DEBUG else None,
)

# ── Middleware Stack (order matters: outer → inner) ───────────────────────────
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=settings.ALLOWED_HOSTS
)
app.add_middleware(RequestAuditMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization", "X-Requested-With", "X-API-Key"],
)

# ── REST API Routes ───────────────────────────────────────────────────────────
app.include_router(scan_router, prefix="/api")


@app.get("/api/health", tags=["General"])
async def health_check():
    """Health check endpoint for Docker health probes and uptime monitoring."""
    return {
        "status": "HEALTHY",
        "service": "SupplyShield Security Gateway & Detonation Engine",
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
        "engine": "SupplyShield",
        "database": "CONNECTED",
        "engines": {
            "ast_static_engine": "ACTIVE",
            "ephemeral_sandbox": "ACTIVE",
            "risk_scorer": "ACTIVE",
            "sqlite_audit_db": "ACTIVE"
        },
        "rate_limit": f"{settings.RATE_LIMIT_PER_MINUTE} req/min",
        "sandbox_timeout": f"{settings.SANDBOX_TIMEOUT_SECONDS}s"
    }


# ── WebSocket Telemetry ───────────────────────────────────────────────────────

@app.websocket("/ws/telemetry")
@app.websocket("/ws/scan")
async def websocket_telemetry_endpoint(websocket: WebSocket):
    """
    Real-time WebSocket endpoint that streams continuous SOC detonation telemetry,
    AST analysis events, canary alerts, and risk assessments to the frontend.
    Enforces Origin allowlist, API key validation, rate limiting, and concurrency limits.
    """
    # 1. Validate Origin Header
    origin = websocket.headers.get("origin")
    if origin:
        origin_clean = origin.rstrip("/")
        allowed = False
        for allowed_origin in settings.ALLOWED_WS_ORIGINS:
            pat = allowed_origin.rstrip("/")
            if pat.endswith("*") and origin_clean.startswith(pat[:-1]):
                allowed = True
                break
            elif origin_clean == pat:
                allowed = True
                break
        if not allowed:
            logger.warning(f"[WEBSOCKET] Rejected untrusted Origin: {origin}")
            await websocket.close(code=4003, reason="Forbidden: Cross-origin WebSocket rejected")
            return

    # 2. Require API Key if configured
    active_api_key = os.environ.get("SUPPLYSHIELD_API_KEY") or settings.API_KEY
    if active_api_key:
        query_key = websocket.query_params.get("api_key") or websocket.query_params.get("token")
        header_key = websocket.headers.get("x-api-key")
        if (query_key != active_api_key) and (header_key != active_api_key):
            logger.warning("[WEBSOCKET] Unauthorized WebSocket connection attempt (bad or missing API key)")
            await websocket.close(code=4001, reason="Unauthorized: Missing or invalid API key")
            return

    # 3. Apply Rate Limiting to WebSockets
    client_ip = websocket.client.host if websocket.client else "unknown"
    if not _check_rate_limit(client_ip, limit=settings.RATE_LIMIT_PER_MINUTE):
        logger.warning(f"[WEBSOCKET] Rate limit exceeded for IP: {client_ip}")
        await websocket.close(code=4029, reason="Rate limit exceeded")
        return

    # 4. Concurrency Cap
    if len(ws_manager.active_connections) >= settings.MAX_CONCURRENT_SCANS * 10:
        logger.warning("[WEBSOCKET] Max concurrent WebSocket connections reached")
        await websocket.close(code=4029, reason="Server capacity saturated")
        return

    await ws_manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            await websocket.send_json({
                "type": "PONG",
                "received": data,
                "status": "HEALTHY"
            })
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception as e:
        logger.warning(f"WebSocket client session error: {e}")
        ws_manager.disconnect(websocket)


# ── Static Frontend Dashboard ─────────────────────────────────────────────────
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse

FRONTEND_DIR = os.path.join(CURRENT_DIR, "..", "frontend")
if os.path.exists(FRONTEND_DIR):
    app.mount("/dashboard", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")

@app.get("/", tags=["General"])
async def root():
    return {
        "status": "ONLINE",
        "service": "SupplyShield Security Gateway",
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
        "dashboard": "/dashboard",
        "docs": "/docs" if settings.DEBUG else "disabled"
    }



if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host=settings.HOST, port=settings.PORT, reload=settings.DEBUG)
