"""
AI-NIDS Backend — FastAPI Application Entry Point.

Starts the API server with CORS, auth, health check, and database initialisation.
"""

import asyncio
import sys
import logging
from pathlib import Path
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from dotenv import load_dotenv

# Ensure project root is in sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

# Load .env before anything reads os.environ
load_dotenv(dotenv_path=BASE_DIR / ".env")

from backend.config.settings import get_settings
from backend.db.session import init_db
from backend.utils.security import configure_jwt
from backend.api.routers.auth import router as auth_router
from backend.api.routers.dashboard import router as dashboard_router
from backend.api.routers.events import events_router, alerts_router
from backend.api.routers.ml import router as ml_router
from backend.api.routers.analytics import router as analytics_router
from backend.api.routers.reports import router as reports_router
from backend.api.routers.system import router as system_router
from backend.api.routers.monitoring import router as monitoring_router
from backend.api.routers.incidents import router as incidents_router
from backend.api.routers.topology import router as topology_router
from backend.api.routers.research import router as research_router
from backend.api.routers.ws import router as ws_router
from backend.websocket.connection_manager import ws_manager

# ---- Logging ----
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
logger = logging.getLogger("ainids")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup / shutdown lifecycle."""
    settings = get_settings()

    # Initialise database (creates tables if missing)
    logger.info("Initialising database...")
    init_db(settings.DATABASE_URL)
    logger.info("Database ready.")

    # Configure JWT signing
    configure_jwt(
        secret_key=settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
        expire_minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES,
    )
    logger.info("JWT configured.")

    # Bind asyncio loop for thread-safe WebSocket broadcasts
    ws_manager.bind_loop(asyncio.get_running_loop())

    # Load genuine ML models (non-fatal if not yet trained)
    try:
        from backend.services.inference_engine import load_models
        from backend.ml.model_manager import model_manager
        from backend.db import session as db_session
        loaded = load_models()
        if loaded:
            logger.info("ML models loaded successfully.")
            if db_session.SessionLocal is not None:
                _db = db_session.SessionLocal()
                try:
                    model_manager.sync_db_models(_db)
                finally:
                    _db.close()
        else:
            logger.warning("ML models not found. Run: python -m backend.scripts.train_models")
    except Exception as e:
        logger.warning(f"ML model loading skipped: {e}")

    logger.info("Intrusence backend started successfully.")

    yield  # App runs here

    try:
        from backend.capture.capture_manager import capture_manager
        capture_manager.stop()
    except Exception:
        pass
    try:
        from backend.services.simulation_engine import stop_simulation
        stop_simulation()
    except Exception:
        pass
    logger.info("Intrusence backend shutting down.")


# ---- Application ----
app = FastAPI(
    title="Intrusence",
    description="Intrusence — Intelligent Network Security Monitoring and Intrusion Detection Platform",
    version="0.1.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# ---- CORS ----
settings = get_settings()
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept"],
)

# ---- Routes ----
app.include_router(auth_router)
app.include_router(dashboard_router)
app.include_router(events_router)
app.include_router(alerts_router)
app.include_router(ml_router)
app.include_router(analytics_router)
app.include_router(reports_router)
app.include_router(system_router)
app.include_router(monitoring_router)
app.include_router(incidents_router)
app.include_router(topology_router)
app.include_router(research_router)
app.include_router(ws_router)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    """Return a clean JSON 500 without leaking stack traces."""
    logger.error(f"Unhandled error on {request.method} {request.url.path}: {exc}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"error": {"code": "INTERNAL_ERROR", "message": "Internal server error"}},
    )


@app.get("/api/health", tags=["System"])
def health_check():
    """Unauthenticated health-check endpoint."""
    return {
        "status": "healthy",
        "service": "Intrusence",
        "version": "0.1.0",
    }
