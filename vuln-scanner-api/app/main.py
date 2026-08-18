from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import FastAPI, HTTPException

from app.engine.daily_scan_service import DailyScanService


app = FastAPI(
    title="Vuln Scanner API",
    description="Central API for CI/CD security evaluation, daily vulnerability scans, reporting, and DevSecOps automation.",
    version="1.0.0"
)


@app.get("/health")
def health_check() -> Dict[str, Any]:
    return {
        "status": "UP",
        "service": "vuln-scanner-api",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.post("/daily-scan")
def run_daily_scan() -> Dict[str, Any]:
    """
    Endpoint called by n8n Schedule Trigger.

    Mode d'action:
    - n8n déclenche le workflow quotidien
    - n8n appelle POST /daily-scan
    - vuln-scanner-api charge les projets configurés
    - le Daily Scan est exécuté
    - le Daily Diff Engine compare avec le scan précédent
    - MongoDB stocke les résultats si disponible
    - un rapport JSON est généré
    - la réponse est retournée à n8n
    """

    try:
        service = DailyScanService()
        result = service.run_daily_scan()

        return {
            "api_status": "success",
            "event_type": "DAILY_SCAN_API_RESPONSE",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "result": result
        }

    except FileNotFoundError as error:
        raise HTTPException(
            status_code=500,
            detail={
                "api_status": "failed",
                "error_type": "CONFIGURATION_ERROR",
                "message": str(error)
            }
        )

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail={
                "api_status": "failed",
                "error_type": "DAILY_SCAN_EXECUTION_ERROR",
                "message": str(error)
            }
        )


@app.get("/daily-scan/status")
def daily_scan_status() -> Dict[str, Any]:
    return {
        "status": "READY",
        "service": "daily-scan",
        "description": "Daily Scan endpoint is available. Use POST /daily-scan to trigger the workflow.",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }