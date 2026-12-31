import uuid

import asyncio
import os
import tempfile
from typing import Optional

from fastapi import APIRouter, UploadFile, File, HTTPException, BackgroundTasks
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from app.schemas.message import MessageRequest
from app.services.message_detection.engine import (
    analyze_message_intelligence,
)

from security.url_analyzer.virustotal_client import (
    scan_url,
    poll_url,
)

from security.url_analyzer.analyzer import (
    _traceon_combine_risk_scores,
    _traceon_get_domain_age,
)
from security.url_analyzer.reputation_intelligence import (
    analyze_url_reputation,
)
from security.apk_analyzer.analyzer import analyze_apk


router = APIRouter(
    prefix="/api/v1",
    tags=["Message Detection"],
)


# ============================================================
# REQUEST SCHEMAS
# ============================================================

class VirusTotalURLRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=4096)
    traceon_score: Optional[int] = Field(
        default=None,
        ge=0,
        le=100,
    )


class MessageVirusTotalPollRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=5)
    traceon_score: int = Field(..., ge=0, le=100)


# ============================================================
# HELPERS
# ============================================================

def _get_risk_level(score: int) -> str:
    if score >= 95:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    if score >= 15:
        return "LOW"
    return "LOW"


def _get_final_message_assessment(
    traceon_score: int,
    virustotal_results: list[dict],
) -> dict:

    completed_scores = []

    for item in virustotal_results:
        combined = item.get("combined_risk")

        if isinstance(combined, dict):
            score = combined.get("combined_risk_score")

            if isinstance(score, int):
                completed_scores.append(score)

    # Preserve TRACEON assessment when VT has no completed result.
    final_score = max(
        [traceon_score] + completed_scores
    )

    return {
        "original_traceon_score": traceon_score,
        "final_risk_score": final_score,
        "final_risk_level": _get_risk_level(final_score),
        "virustotal_completed_urls": len(completed_scores),
        "virustotal_total_urls": len(virustotal_results),
    }


# ============================================================
# ============================================================
# MESSAGE SCANNER
# TRACEON IMMEDIATE + BACKGROUND EXTERNAL INTELLIGENCE
# ============================================================

_MESSAGE_INTELLIGENCE_JOBS: dict[str, dict] = {}
async def _run_message_domain_age_job(job_id: str, urls: list[str]):
    job = _MESSAGE_INTELLIGENCE_JOBS.get(job_id)
    if not job:
        return

    async def lookup(url: str) -> dict:
        try:
            result = await run_in_threadpool(_traceon_get_domain_age, url)
            if not isinstance(result, dict):
                result = {"status": "unavailable"}
            return {"url": url, **result}
        except Exception as exc:
            return {
                "url": url,
                "status": "unavailable",
                "error": str(exc),
            }

    results = await asyncio.gather(*(lookup(url) for url in urls))
    job["domain_age"] = {
        "status": "completed",
        "results": results,
    }



async def _run_message_intelligence_job(
    job_id: str,
    urls: list[str],
):
    job = _MESSAGE_INTELLIGENCE_JOBS.get(job_id)

    if not job:
        return

    async def _check_reputation(url: str) -> dict:
        try:
            reputation = await run_in_threadpool(
                analyze_url_reputation, url
            )
            modules = (
                reputation.get("modules", {})
                if isinstance(reputation, dict) else {}
            )

            return {
                "url": url,
                "success": reputation.get("success", False),
                "urlhaus": modules.get("urlhaus", {}),
                "google_safe_browsing": modules.get(
                    "google_safe_browsing", {}
                ),
            }
        except Exception as exc:
            return {
                "url": url,
                "success": False,
                "status": "unavailable",
                "error": str(exc),
            }

    async def _submit_virustotal(url: str) -> dict:
        try:
            result = await run_in_threadpool(scan_url, url)
            return {
                "url": url,
                "status": result.get("status", "unknown"),
                "success": result.get("success", False),
                "result": result,
            }
        except Exception as exc:
            return {
                "url": url,
                "status": "failed",
                "success": False,
                "error": str(exc),
            }

    try:
        reputation_task = asyncio.gather(
            *(_check_reputation(url) for url in urls),
            return_exceptions=True,
        )
        virustotal_task = asyncio.gather(
            *(_submit_virustotal(url) for url in urls),
            return_exceptions=True,
        )

        reputation_results, virustotal_results = await asyncio.gather(
            reputation_task, virustotal_task
        )

        reputation_results = [
            item if isinstance(item, dict) else {
                "success": False,
                "status": "unavailable",
                "error": str(item),
            }
            for item in reputation_results
        ]

        virustotal_results = [
            item if isinstance(item, dict) else {
                "status": "failed",
                "success": False,
                "error": str(item),
            }
            for item in virustotal_results
        ]

        job["reputation_intelligence"] = {
            "status": "completed",
            "results": reputation_results,
        }

        job["virustotal"] = {
            "status": (
                "pending"
                if any(
                    item.get("status") == "pending"
                    for item in virustotal_results
                )
                else "completed"
            ),
            "results": virustotal_results,
        }

        job["status"] = "completed"

    except Exception as exc:
        job["status"] = "failed"
        job["error"] = str(exc)


@router.post("/scan/message")
async def scan_message(
    request: MessageRequest,
    background_tasks: BackgroundTasks,
):
    result = await run_in_threadpool(
        analyze_message_intelligence,
        request.message,
    )

    if not isinstance(result, dict):
        return {
            "success": False,
            "input_type": "message",
            "result": result,
        }

    traceon_score = result.get("risk_score", 0)

    if (
        not isinstance(traceon_score, int)
        or isinstance(traceon_score, bool)
    ):
        traceon_score = 0

    extracted_urls = result.get("extracted_urls", [])

    if not isinstance(extracted_urls, list):
        extracted_urls = []

    unique_urls = list(dict.fromkeys(
        url.strip()
        for url in extracted_urls
        if isinstance(url, str) and url.strip()
    ))[:5]

    job_id = str(uuid.uuid4())

    _MESSAGE_INTELLIGENCE_JOBS[job_id] = {
        "job_id": job_id,
        "status": "pending",
        "reputation_intelligence": {
            "status": (
                "pending" if unique_urls else "not_applicable"
            ),
            "results": [],
        },
        "virustotal": {
            "status": (
                "pending" if unique_urls else "not_applicable"
            ),
            "results": [],
        },
        "domain_age": {
            "status": "pending" if unique_urls else "not_applicable",
            "results": [],
        },
    }

    if unique_urls:
        background_tasks.add_task(
            _run_message_intelligence_job,
            job_id,
            unique_urls,
        )
        background_tasks.add_task(
            _run_message_domain_age_job,
            job_id,
            unique_urls,
        )
    else:
        _MESSAGE_INTELLIGENCE_JOBS[job_id]["status"] = "completed"

    final_assessment = _get_final_message_assessment(
        traceon_score, []
    )

    return {
        "success": result.get("success", True),
        "input_type": "message",
        "result": result,
        "job_id": job_id,
        "virustotal": {
            "enabled": bool(unique_urls),
            "status": (
                "pending" if unique_urls else "not_applicable"
            ),
            "total_urls": len(unique_urls),
            "results": [
                {
                    "url": url,
                    "status": "pending",
                    "success": False,
                }
                for url in unique_urls
            ],
        },
        "reputation_intelligence": {
            "enabled": bool(unique_urls),
            "status": (
                "pending" if unique_urls else "not_applicable"
            ),
            "total_urls": len(unique_urls),
            "results": [],
        },
        "final_assessment": final_assessment,
    }


# ============================================================
# MESSAGE EXTERNAL INTELLIGENCE STATUS
# ============================================================

@router.get("/scan/message/status/{job_id}")
async def get_message_intelligence_status(job_id: str):
    job = _MESSAGE_INTELLIGENCE_JOBS.get(job_id)

    if not job:
        raise HTTPException(
            status_code=404,
            detail="Message intelligence job not found or expired.",
        )

    return {
        "success": True,
        "job_id": job_id,
        "status": job["status"],
        "reputation_intelligence": job["reputation_intelligence"],
        "virustotal": job["virustotal"],
        "domain_age": job.get("domain_age", {"status": "not_applicable", "results": []}),
    }

# MESSAGE SCANNER - VIRUSTOTAL POLLING
# ============================================================

@router.post("/virustotal/message/poll")
async def poll_message_virustotal(
    request: MessageVirusTotalPollRequest,
):

    poll_urls = list(dict.fromkeys(
        item.strip()
        for item in request.urls
        if isinstance(item, str) and item.strip()
    ))

    async def _poll_one_url(url: str) -> dict:
        try:
            vt_result = await run_in_threadpool(poll_url, url)

            item = {
                "url": url,
                "status": vt_result.get("status", "unknown"),
                "success": vt_result.get("success", False),
                "result": vt_result,
            }

            if vt_result.get("status") == "completed":
                statistics = vt_result.get("statistics", {})

                combined = await run_in_threadpool(
                    _traceon_combine_risk_scores,
    _traceon_get_domain_age,
                    request.traceon_score,
                    statistics,
                )
                item["combined_risk"] = combined

            return item

        except Exception as exc:
            return {
                "url": url,
                "status": "failed",
                "success": False,
                "error": str(exc),
            }

    results = await asyncio.gather(
        *(_poll_one_url(url) for url in poll_urls)
    )

    # 5. Final score = highest combined URL risk or original TRACEON score.
    final_assessment = _get_final_message_assessment(
        request.traceon_score,
        results,
    )

    statuses = [item.get("status") for item in results]

    if statuses and all(status == "completed" for status in statuses):
        overall_status = "completed"
    elif any(status == "pending" for status in statuses):
        overall_status = "pending"
    elif any(status == "completed" for status in statuses):
        overall_status = "partial"
    else:
        overall_status = "failed"

    return {
        "success": True,
        "input_type": "message_virustotal",
        "status": overall_status,
        "virustotal": {
            "total_urls": len(results),
            "results": results,
        },
        "final_assessment": final_assessment,
    }


# ============================================================
# EXISTING URL SCANNER - PRESERVED
# ============================================================

@router.post("/virustotal/scan", tags=["VirusTotal"])
async def scan_virustotal(request: VirusTotalURLRequest):

    url = request.url.strip()

    result = await run_in_threadpool(
        scan_url,
        url,
    )

    return {
        "success": result.get("success", False),
        "input_type": "virustotal",
        "result": result,
    }


@router.post("/virustotal/poll", tags=["VirusTotal"])
async def poll_virustotal(request: VirusTotalURLRequest):

    url = request.url.strip()

    result = await run_in_threadpool(
        poll_url,
        url,
    )

    response = {
        "success": result.get("success", False),
        "input_type": "virustotal",
        "result": result,
    }

    if (
        result.get("status") == "completed"
        and isinstance(request.traceon_score, int)
        and not isinstance(request.traceon_score, bool)
    ):

        statistics = result.get("statistics", {})

        combined = await run_in_threadpool(
            _traceon_combine_risk_scores,
    _traceon_get_domain_age,
            request.traceon_score,
            statistics,
        )

        response["combined_risk"] = combined
        response["final_risk_score"] = combined["combined_risk_score"]
        response["final_risk_level"] = combined["risk_level"]

    return response

# ============================================================
# APK SCANNER - STATIC SECURITY ANALYSIS
# ============================================================

@router.post("/scan/apk", tags=["APK Scanner"])
async def scan_apk(file: UploadFile = File(...)):

    if not file.filename or not file.filename.lower().endswith(".apk"):
        raise HTTPException(
            status_code=400,
            detail="Only APK files are supported."
        )

    temp_path = None
    max_size = 200 * 1024 * 1024
    total_size = 0

    try:
        with tempfile.NamedTemporaryFile(
            suffix=".apk",
            delete=False
        ) as temp_file:

            temp_path = temp_file.name

            while True:
                chunk = await file.read(1024 * 1024)

                if not chunk:
                    break

                total_size += len(chunk)

                if total_size > max_size:
                    raise HTTPException(
                        status_code=413,
                        detail="APK exceeds maximum allowed size of 200 MB."
                    )

                temp_file.write(chunk)

        result = await run_in_threadpool(
            analyze_apk,
            temp_path
        )

        return result

    finally:
        await file.close()

        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)


