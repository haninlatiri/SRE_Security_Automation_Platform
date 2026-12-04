from datetime import datetime, timezone
from typing import Any, Dict
from fastapi import FastAPI, HTTPException
from app.engine.daily_scan_service import DailyScanService
from uuid import uuid4
from pymongo.errors import DuplicateKeyError
from app.database.mongo_client import MongoClientManager
from fastapi.encoders import jsonable_encoder
from prometheus_client import make_asgi_app


app = FastAPI(
    title="Vuln Scanner API",
    description="Central API for CI/CD security evaluation, daily vulnerability scans, reporting, and DevSecOps automation.",
    version="1.0.0"
)

metrics_app = make_asgi_app()
app.mount("/metrics", metrics_app)


@app.get("/health")
def health_check() -> Dict[str, Any]:
    return {
        "status": "UP",
        "service": "vuln-scanner-api",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

@app.post("/daily-scan", status_code=202)
def run_daily_scan() -> Dict[str, Any]:
    """
    Queue a Daily Vulnerability Scan.

    The API does not execute the heavy scan itself.
    It creates a pending job in MongoDB and returns immediately.

    The vuln-scanner-worker is responsible for:
    - claiming the job
    - executing DailyScanService
    - updating the job status
    - storing the final result
    """

    mongo = MongoClientManager()

    if not mongo.connect():
        raise HTTPException(
            status_code=503,
            detail={
                "api_status": "failed",
                "error_type": "MONGODB_UNAVAILABLE",
                "message": "Unable to queue Daily Scan because MongoDB is unavailable."
            }
        )

    jobs = mongo.get_collection("scan_jobs")

    scan_id = str(uuid4())
    now = datetime.now(timezone.utc)

    job = {
        "scan_id": scan_id,
        "scan_type": "daily_scan",
        "status": "pending",
        "attempts": 0,
        "max_attempts": 3,
        "active_slot": "daily_scan",
        "created_at": now,
        "started_at": None,
        "finished_at": None,
        "result": None,
        "error": None
    }

    try:
        jobs.insert_one(job)

        return {
            "api_status": "accepted",
            "event_type": "DAILY_SCAN_QUEUED",
            "timestamp": now.isoformat(),
            "scan_id": scan_id,
            "status": "pending",
            "status_url": f"/daily-scan/status/{scan_id}"
        }

    except DuplicateKeyError:
        active_job = jobs.find_one(
            {
                "active_slot": "daily_scan",
                "status": {
                    "$in": [
                        "pending",
                        "running"
                    ]
                }
            },
            {
                "_id": 0,
                "scan_id": 1,
                "status": 1,
                "created_at": 1,
                "started_at": 1
            }
        )

        raise HTTPException(
            status_code=409,
            detail={
                "api_status": "conflict",
                "error_type": "DAILY_SCAN_ALREADY_ACTIVE",
                "message": "A Daily Scan is already pending or running.",
                "active_scan": jsonable_encoder(active_job)
            }
        )

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail={
                "api_status": "failed",
                "error_type": "DAILY_SCAN_QUEUE_ERROR",
                "message": str(error)
            }
        )

    finally:
        mongo.close()

@app.get("/daily-scan/status")
def daily_scan_status() -> Dict[str, Any]:
    return {
        "status": "READY",
        "service": "daily-scan",
        "description": "Daily Scan endpoint is available. Use POST /daily-scan to trigger the workflow.",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
@app.get("/daily-scan/status/{scan_id}")
def get_daily_scan_status(scan_id: str) -> Dict[str, Any]:
    """
    Return the lifecycle and result of a Daily Scan job.
    """

    mongo = MongoClientManager()

    if not mongo.connect():
        raise HTTPException(
            status_code=503,
            detail={
                "api_status": "failed",
                "error_type": "MONGODB_UNAVAILABLE",
                "message": "Unable to retrieve Daily Scan status."
            }
        )

    try:
        jobs = mongo.get_collection("scan_jobs")

        job = jobs.find_one(
            {
                "scan_id": scan_id
            },
            {
                "_id": 0
            }
        )

        if job is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "api_status": "failed",
                    "error_type": "DAILY_SCAN_NOT_FOUND",
                    "message": f"Daily Scan '{scan_id}' was not found."
                }
            )

        return {
            "api_status": "success",
            "event_type": "DAILY_SCAN_STATUS",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "scan": job
        }

    finally:
        mongo.close()