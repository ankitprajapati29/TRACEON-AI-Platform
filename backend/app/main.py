from dotenv import load_dotenv
load_dotenv()

from contextlib import asynccontextmanager
from datetime import datetime, timezone
from uuid import uuid4
from urllib.parse import urlparse
from io import BytesIO

import logging
import time
import threading
import re

from starlette.concurrency import run_in_threadpool
from fastapi import FastAPI, Request, HTTPException, BackgroundTasks, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from pydantic import BaseModel
from gtts import gTTS

from app.api.v1.router import router as api_router
from security.url_analyzer.analyzer import analyze_single_url, _traceon_get_domain_age

# =====================================================
# LOGGING
# =====================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)

logger = logging.getLogger("TRACEON_AI")
# =====================================================
# DOMAIN AGE BACKGROUND JOBS
# =====================================================

_DOMAIN_AGE_JOBS: dict[str, dict] = {}


def _run_domain_age_job(job_id: str, url: str):
    try:
        result = _traceon_get_domain_age(url)

        if isinstance(result, dict) and result.get("status") not in ("unavailable", "failed"):
            _DOMAIN_AGE_JOBS[job_id] = {
                "status": "completed",
                "domain_age": result,
            }
        else:
            _DOMAIN_AGE_JOBS[job_id] = {
                "status": "unavailable",
                "domain_age": result,
            }

    except Exception:
        logger.exception("Domain Age background job failed: %s", job_id)
        _DOMAIN_AGE_JOBS[job_id] = {
            "status": "unavailable",
            "domain_age": {
                "status": "unavailable",
                "registered_on": None,
                "age_days": None,
                "age_text": None,
            },
        }



# =====================================================
# URL SCANNER SCHEMA
# =====================================================

class URLScanRequest(BaseModel):
    url: str


# =====================================================
# APPLICATION LIFECYCLE
# =====================================================

@asynccontextmanager
async def lifespan(app: FastAPI):

    logger.info("TRACEON AI starting...")

    app.state.started_at = time.time()
    app.state.startup_time = datetime.now(timezone.utc)

    logger.info("TRACEON AI is ready.")

    yield

    logger.info("TRACEON AI shutting down...")


# =====================================================
# FASTAPI APPLICATION
# =====================================================

app = FastAPI(
    title="TRACEON AI",
    summary="Multi-Channel AI Cyber Scam Detection Platform",
    description="""
TRACEON AI - Cyber Scam Detection Platform.

Current implementation:

- Message Scam Detection
- Explainable Risk Assessment
- Suspicious Indicator Detection
- Advanced URL Risk Analysis

Future modules:

- QR Code Analysis
- Phone Intelligence
- File Forensics
- Call Transcript Analysis
- Local AI Integration
""",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)


# =====================================================
# CORS
# =====================================================

ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5174",
    "https://traceon-ai-frontend.onrender.com",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Request-ID"],
    expose_headers=["X-Request-ID", "X-Process-Time"],
)


# =====================================================
# REQUEST TRACKING
# =====================================================

@app.middleware("http")
async def request_tracking(request: Request, call_next):

    request_id = str(uuid4())
    request.state.request_id = request_id

    start_time = time.perf_counter()

    try:

        response = await call_next(request)

        duration = time.perf_counter() - start_time

        response.headers["X-Request-ID"] = request_id
        response.headers["X-Process-Time"] = f"{duration:.4f}"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        logger.info(
            "%s %s | Status: %s | Duration: %.4fs | Request: %s",
            request.method,
            request.url.path,
            response.status_code,
            duration,
            request_id,
        )

        return response

    except Exception:

        logger.exception("Request failed: %s", request_id)

        raise


# =====================================================
# ERROR HANDLING
# =====================================================

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):

    return JSONResponse(
        status_code=422,
        content={
            "success": False,
            "error": {
                "code": "VALIDATION_ERROR",
                "message": "Invalid request data.",
                "details": exc.errors(),
            },
            "request_id": getattr(request.state, "request_id", None),
        },
    )


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):

    return JSONResponse(
        status_code=exc.status_code,
        content={
            "success": False,
            "error": {
                "code": "HTTP_ERROR",
                "message": str(exc.detail),
            },
            "request_id": getattr(request.state, "request_id", None),
        },
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):

    logger.exception("Unexpected application error")

    return JSONResponse(
        status_code=500,
        content={
            "success": False,
            "error": {
                "code": "INTERNAL_SERVER_ERROR",
                "message": "An unexpected server error occurred.",
            },
            "request_id": getattr(request.state, "request_id", None),
        },
    )


# =====================================================
# SYSTEM ENDPOINTS
# =====================================================

@app.get("/", tags=["System"])
async def root():

    return {
        "project": "TRACEON AI",
        "version": app.version,
        "status": "running",
        "documentation": "/docs",
    }


@app.get("/api/v1/health", tags=["System"])
async def health():

    return {
        "success": True,
        "status": "healthy",
        "service": "TRACEON AI API",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# =====================================================
# URL SCANNER - ADVANCED ANALYZER INTEGRATION
# =====================================================

@app.post("/api/v1/scan/url", tags=["URL Scanner"])
async def scan_url(request: URLScanRequest, background_tasks: BackgroundTasks, response: Response):

    url = request.url.strip()

    # -------------------------------------------------
    # URL VALIDATION
    # -------------------------------------------------

    try:

        parsed = urlparse(url)

        if parsed.scheme not in ["http", "https"] or not parsed.hostname:

            return {
                "success": False,
                "result": None,
                "detail": "Invalid HTTP or HTTPS URL.",
            }

    except Exception:

        return {
            "success": False,
            "result": None,
            "detail": "Invalid URL.",
        }

    # -------------------------------------------------
    # ADVANCED URL SECURITY ANALYSIS
    # -------------------------------------------------

    try:

        _api_scan_start = time.perf_counter()
        _analyzer_start = time.perf_counter()
        analysis = await run_in_threadpool(analyze_single_url, url)
        response.headers["X-Analyzer-Time"] = f"{time.perf_counter() - _analyzer_start:.4f}"

        print(f"TRACEON API TIMING | analyzer={time.perf_counter() - _api_scan_start:.3f}s", flush=True)

        if not isinstance(analysis, dict):

            return {
                "success": False,
                "result": None,
                "detail": "URL analysis returned an invalid response.",
            }

        if analysis.get("success") is False:

            return {
                "success": False,
                "result": None,
                "detail": analysis.get("message", "URL analysis failed."),
                "analysis": analysis,
            }

    except Exception as exc:

        logger.exception("Advanced URL analysis failed")

        return {
            "success": False,
            "result": None,
            "detail": "Advanced URL analysis failed.",
            "error": str(exc),
        }

    # -------------------------------------------------
        # -------------------------------------------------
    # START NON-BLOCKING DOMAIN AGE LOOKUP
    # -------------------------------------------------

    domain_age_job_id = str(uuid4())
    _DOMAIN_AGE_JOBS[domain_age_job_id] = {
        "status": "pending",
        "domain_age": {
            "status": "pending",
            "domain": parsed.hostname,
            "registered_on": None,
            "age_days": None,
            "age_text": None,
        },
    }

    threading.Thread(
        target=_run_domain_age_job,
        args=(domain_age_job_id, url),
        daemon=True,
        name=f"traceon-domain-age-{domain_age_job_id[:8]}",
    ).start()

    # -------------------------------------------------# EXTRACT SECURITY ASSESSMENT
    # -------------------------------------------------

    security_analysis = analysis.get("security_analysis", {})

    if not isinstance(security_analysis, dict):
        security_analysis = {}

    risk_score = analysis.get(
        "risk_score",
        security_analysis.get("risk_score", 0),
    )

    risk_level = analysis.get(
        "risk_level",
        security_analysis.get("risk_level", "LOW"),
    )

    findings = analysis.get(
        "security_findings",
        security_analysis.get("findings", []),
    )

    module_results = security_analysis.get(
        "module_results",
        {},
    )

    modules_successful = analysis.get(
        "security_modules_successful",
        security_analysis.get("modules_successful", []),
    )

    modules_failed = analysis.get(
        "security_modules_failed",
        security_analysis.get("modules_failed", []),
    )

    # -------------------------------------------------
    # RECOMMENDATION
    # -------------------------------------------------

    risk_level = str(risk_level).upper()

    if risk_level == "HIGH":

        recommendation = (
            "Avoid opening this URL. Multiple suspicious security "
            "indicators were detected. Do not enter personal, financial, "
            "or authentication information."
        )

    elif risk_level == "MEDIUM":

        recommendation = (
            "Proceed cautiously. Verify the website, domain identity, "
            "and detected suspicious indicators before interacting with it."
        )

    else:

        recommendation = (
            "No major suspicious indicators were detected by the analysis. "
            "This does not guarantee that the URL is completely safe."
        )

    # -------------------------------------------------
    # RESULT
    # -------------------------------------------------

    # Explicit external provider status for frontend.
    reputation_wrapper = module_results.get("phase_3_5_reputation", {})
    if not isinstance(reputation_wrapper, dict):
        reputation_wrapper = {}

    reputation_data = reputation_wrapper.get("data", {})
    if not isinstance(reputation_data, dict):
        reputation_data = {}

    provider_modules = reputation_data.get("modules", {})
    if not isinstance(provider_modules, dict):
        provider_modules = {}

    security_providers = {}

    for provider_name in ("virustotal", "urlhaus", "google_safe_browsing"):
        provider_data = provider_modules.get(provider_name)

        if not isinstance(provider_data, dict):
            continue

        status = provider_data.get("status")
        available = provider_data.get("available")
        threat_match = provider_data.get("threat_match")

        if not status:
            if threat_match is True:
                status = "threat_found"
            elif available is True:
                status = "no_match"
            elif available is False:
                status = "unavailable"
            else:
                status = "unknown"

        security_providers[provider_name] = {
            "status": status,
            "available": available,
            "threat_match": threat_match,
            "message": provider_data.get("message"),
        }

    result = {
        "scan_type": "url",

        "url": analysis.get("url", url),

        "original_url": analysis.get(
            "original_url",
            url,
        ),

        "normalized_url": analysis.get(
            "normalized_url",
            url,
        ),

        "domain": analysis.get(
            "domain",
            analysis.get("hostname", parsed.hostname),
        ),

        "hostname": analysis.get(
            "hostname",
            parsed.hostname,
        ),

        "domain_age": _DOMAIN_AGE_JOBS[domain_age_job_id]["domain_age"],

        "is_valid": analysis.get(
            "is_valid",
            True,
        ),

        "scheme": analysis.get(
            "scheme",
            parsed.scheme,
        ),

        "path": analysis.get(
            "path",
            parsed.path or "/",
        ),

        "query": analysis.get(
            "query",
            parsed.query,
        ),

        "fragment": analysis.get(
            "fragment",
            parsed.fragment,
        ),

        "validation_errors": analysis.get(
            "validation_errors",
            [],
        ),

        "risk_score": risk_score,

        "risk_level": risk_level,

        "indicators": findings,

        "security_findings": findings,

        "security_analysis": security_analysis,

        "module_results": module_results,

        "security_providers": security_providers,

        "modules_successful": modules_successful,

        "modules_failed": modules_failed,

        "recommendation": recommendation,
    }

    return {
        "success": True,
        "result": result,
        "domain_age_job_id": domain_age_job_id,
    }


# =====================================================
# DOMAIN AGE STATUS
# =====================================================

@app.get("/api/v1/scan/url/domain-age/{job_id}", tags=["URL Scanner"])
async def get_domain_age_status(job_id: str):
    job = _DOMAIN_AGE_JOBS.get(job_id)

    if not job:
        raise HTTPException(
            status_code=404,
            detail="Domain Age job not found.",
        )

    return {
        "success": True,
        "job_id": job_id,
        "status": job["status"],
        "domain_age": job["domain_age"],
    }


# =====================================================
# MESSAGE SCANNER ROUTER
# =====================================================

app.include_router(api_router)


# =====================================================
# VOICE ASSISTANCE - GTTS
# =====================================================

class VoiceRequest(BaseModel):
    text: str
    lang: str = "en"


def generate_voice(text: str, lang: str) -> BytesIO:
    audio_buffer = BytesIO()

    tts = gTTS(text=text, lang=lang)
    tts.write_to_fp(audio_buffer)

    audio_buffer.seek(0)
    return audio_buffer


@app.post("/api/v1/voice/speak", tags=["Voice Assistance"])
async def speak_text(request: VoiceRequest):

    text = request.text.strip()
    lang = request.lang.lower().strip()

    if not text:
        raise HTTPException(
            status_code=400,
            detail="Text cannot be empty."
        )

    if len(text) > 3000:
        raise HTTPException(
            status_code=400,
            detail="Text must not exceed 3000 characters."
        )

    if lang not in ["en", "hi"]:
        raise HTTPException(
            status_code=400,
            detail="Supported languages: English (en), Hindi (hi)."
        )

    try:
        audio_buffer = await run_in_threadpool(
            generate_voice, text, lang
        )

        return StreamingResponse(
            audio_buffer,
            media_type="audio/mpeg",
            headers={
                "Content-Disposition": "inline; filename=traceon-voice.mp3"
            }
        )

    except Exception:
        logger.exception("Voice generation failed")

        raise HTTPException(
            status_code=502,
            detail="Voice generation failed. Please try again."
        )

