import os
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from pymongo import ASCENDING, ReturnDocument
from pymongo.errors import PyMongoError

from app.database.mongo_client import MongoClientManager
from app.engine.daily_scan_service import DailyScanService


POLL_INTERVAL_SECONDS = int(
    os.getenv("WORKER_POLL_INTERVAL_SECONDS", "5")
)

HEARTBEAT_INTERVAL_SECONDS = int(
    os.getenv("WORKER_HEARTBEAT_INTERVAL_SECONDS", "10")
)

STALE_JOB_SECONDS = int(
    os.getenv("WORKER_STALE_JOB_SECONDS", "120")
)

DEFAULT_MAX_ATTEMPTS = int(
    os.getenv("WORKER_MAX_ATTEMPTS", "3")
)

WORKER_ID = os.getenv(
    "WORKER_ID",
    socket.gethostname()
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class VulnerabilityScanWorker:

    def __init__(self):
        self.mongo = MongoClientManager()

        self.scan_jobs = None
        self.worker_status = None

    # ---------------------------------------------------------
    # MongoDB
    # ---------------------------------------------------------

    def connect(self) -> None:

        while not self.mongo.connect():
            print(
                "[worker] MongoDB unavailable. "
                "Retrying in 5 seconds..."
            )
            time.sleep(5)

        self.scan_jobs = self.mongo.get_collection(
            "scan_jobs"
        )

        self.worker_status = self.mongo.get_collection(
            "worker_status"
        )

        print(
            f"[worker] Connected to MongoDB "
            f"as {WORKER_ID}"
        )

    # ---------------------------------------------------------
    # Worker heartbeat
    # ---------------------------------------------------------

    def update_worker_heartbeat(
        self,
        state: str,
        scan_id: Optional[str] = None
    ) -> None:

        if self.worker_status is None:
            return

        document = {
            "worker_id": WORKER_ID,
            "service": "vuln-scanner-worker",
            "state": state,
            "last_heartbeat": utc_now()
        }

        if scan_id:
            document["current_scan_id"] = scan_id
        else:
            document["current_scan_id"] = None

        self.worker_status.update_one(
            {
                "_id": "vuln-scanner-worker"
            },
            {
                "$set": document
            },
            upsert=True
        )

    # ---------------------------------------------------------
    # Atomic job claim
    # ---------------------------------------------------------

    def claim_next_job(
        self
    ) -> Optional[Dict[str, Any]]:

        now = utc_now()

        job = self.scan_jobs.find_one_and_update(
            {
                "status": "pending",
                "attempts": {
                    "$lt": DEFAULT_MAX_ATTEMPTS
                }
            },
            {
                "$set": {
                    "status": "running",
                    "started_at": now,
                    "last_heartbeat": now,
                    "worker_id": WORKER_ID,
                    "error": None
                },
                "$inc": {
                    "attempts": 1
                }
            },
            sort=[
                ("created_at", ASCENDING)
            ],
            return_document=ReturnDocument.AFTER
        )

        return job

    # ---------------------------------------------------------
    # Job heartbeat
    # ---------------------------------------------------------

    def heartbeat_loop(
        self,
        job_id,
        scan_id: str,
        stop_event: threading.Event
    ) -> None:

        while not stop_event.wait(
            HEARTBEAT_INTERVAL_SECONDS
        ):

            now = utc_now()

            result = self.scan_jobs.update_one(
                {
                    "_id": job_id,
                    "status": "running",
                    "worker_id": WORKER_ID
                },
                {
                    "$set": {
                        "last_heartbeat": now
                    }
                }
            )

            self.update_worker_heartbeat(
                state="busy",
                scan_id=scan_id
            )

            if result.matched_count == 0:
                return

    # ---------------------------------------------------------
    # Successful completion
    # ---------------------------------------------------------

    def complete_job(
        self,
        job: Dict[str, Any],
        result: Dict[str, Any]
    ) -> None:

        self.scan_jobs.update_one(
            {
                "_id": job["_id"],
                "status": "running",
                "worker_id": WORKER_ID
            },
            {
                "$set": {
                    "status": "done",
                    "finished_at": utc_now(),
                    "last_heartbeat": utc_now(),
                    "result": result,
                    "error": None
                },
                "$unset": {
                    "active_slot": ""
                }
            }
        )

        print(
            f"[worker] Scan {job.get('scan_id')} completed"
        )

    # ---------------------------------------------------------
    # Failed execution / retry
    # ---------------------------------------------------------

    def handle_job_failure(
        self,
        job: Dict[str, Any],
        error: Exception
    ) -> None:

        attempts = int(
            job.get("attempts", 0)
        )

        max_attempts = int(
            job.get(
                "max_attempts",
                DEFAULT_MAX_ATTEMPTS
            )
        )

        error_message = str(error)[:2000]

        if attempts >= max_attempts:

            self.scan_jobs.update_one(
                {
                    "_id": job["_id"],
                    "status": "running"
                },
                {
                    "$set": {
                        "status": "failed",
                        "finished_at": utc_now(),
                        "error": error_message
                    },
                    "$unset": {
                        "active_slot": ""
                    }
                }
            )

            print(
                f"[worker] Scan {job.get('scan_id')} "
                f"failed permanently after "
                f"{attempts} attempts: "
                f"{error_message}"
            )

            return

        self.scan_jobs.update_one(
            {
                "_id": job["_id"],
                "status": "running"
            },
            {
                "$set": {
                    "status": "pending",
                    "started_at": None,
                    "error": error_message,
                    "last_error_at": utc_now()
                },
                "$unset": {
                    "worker_id": "",
                    "last_heartbeat": ""
                }
            }
        )

        print(
            f"[worker] Scan {job.get('scan_id')} "
            f"returned to pending "
            f"after attempt {attempts}: "
            f"{error_message}"
        )

    # ---------------------------------------------------------
    # Crash recovery
    # ---------------------------------------------------------

    def recover_stale_jobs(self) -> None:

        cutoff = utc_now() - timedelta(
            seconds=STALE_JOB_SECONDS
        )

        stale_jobs = self.scan_jobs.find(
            {
                "status": "running",
                "$or": [
                    {
                        "last_heartbeat": {
                            "$lt": cutoff
                        }
                    },
                    {
                        "last_heartbeat": {
                            "$exists": False
                        },
                        "started_at": {
                            "$lt": cutoff
                        }
                    }
                ]
            }
        )

        for job in stale_jobs:

            attempts = int(
                job.get("attempts", 0)
            )

            max_attempts = int(
                job.get(
                    "max_attempts",
                    DEFAULT_MAX_ATTEMPTS
                )
            )

            if attempts >= max_attempts:

                self.scan_jobs.update_one(
                    {
                        "_id": job["_id"],
                        "status": "running"
                    },
                    {
                        "$set": {
                            "status": "failed",
                            "finished_at": utc_now(),
                            "error": (
                                "Worker heartbeat expired "
                                "and maximum attempts "
                                "were reached."
                            )
                        },
                        "$unset": {
                            "active_slot": ""
                        }
                    }
                )

                print(
                    f"[worker] Stale scan "
                    f"{job.get('scan_id')} marked failed"
                )

            else:

                self.scan_jobs.update_one(
                    {
                        "_id": job["_id"],
                        "status": "running"
                    },
                    {
                        "$set": {
                            "status": "pending",
                            "started_at": None,
                            "error": (
                                "Previous worker execution "
                                "lost its heartbeat."
                            ),
                            "last_error_at": utc_now()
                        },
                        "$unset": {
                            "worker_id": "",
                            "last_heartbeat": ""
                        }
                    }
                )

                print(
                    f"[worker] Recovered stale scan "
                    f"{job.get('scan_id')} "
                    f"and returned it to pending"
                )

    # ---------------------------------------------------------
    # Execute one job
    # ---------------------------------------------------------

    def process_job(
        self,
        job: Dict[str, Any]
    ) -> None:

        scan_id = job.get("scan_id")

        print(
            f"[worker] Processing scan {scan_id} "
            f"(attempt {job.get('attempts')})"
        )

        stop_event = threading.Event()

        heartbeat_thread = threading.Thread(
            target=self.heartbeat_loop,
            args=(
                job["_id"],
                scan_id,
                stop_event
            ),
            daemon=True
        )

        heartbeat_thread.start()

        service = None

        try:

            self.update_worker_heartbeat(
                state="busy",
                scan_id=scan_id
            )

            service = DailyScanService()

            result = service.run_daily_scan()

            self.complete_job(
                job=job,
                result=result
            )

        except Exception as error:

            self.handle_job_failure(
                job=job,
                error=error
            )

        finally:

            stop_event.set()

            heartbeat_thread.join(
                timeout=HEARTBEAT_INTERVAL_SECONDS + 1
            )

            if (
                service is not None
                and hasattr(service, "mongo")
            ):
                service.mongo.close()

            self.update_worker_heartbeat(
                state="idle"
            )

    # ---------------------------------------------------------
    # Worker main loop
    # ---------------------------------------------------------

    def run(self) -> None:

        self.connect()

        print(
            "[worker] Vulnerability scanner worker started"
        )

        while True:

            try:

                self.update_worker_heartbeat(
                    state="idle"
                )

                self.recover_stale_jobs()

                job = self.claim_next_job()

                if job is None:
                    time.sleep(
                        POLL_INTERVAL_SECONDS
                    )
                    continue

                self.process_job(job)

            except PyMongoError as error:

                print(
                    f"[worker] MongoDB error: {error}"
                )

                time.sleep(5)

            except KeyboardInterrupt:

                print(
                    "[worker] Shutdown requested"
                )

                break

            except Exception as error:

                print(
                    f"[worker] Unexpected error: {error}"
                )

                time.sleep(5)

        self.mongo.close()


def main():
    worker = VulnerabilityScanWorker()
    worker.run()


if __name__ == "__main__":
    main()