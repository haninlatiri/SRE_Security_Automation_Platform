import os
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from pymongo import MongoClient, DESCENDING
from pymongo.errors import PyMongoError, ServerSelectionTimeoutError


class MongoClientManager:
    def __init__(self):
        self.mongo_uri = os.getenv("MONGO_URI", "mongodb://mongodb:27017")
        self.database_name = os.getenv("MONGO_DATABASE", "devsecops_sre_platform")
        self.client: Optional[MongoClient] = None
        self.database = None

    def connect(self) -> bool:
        try:
            self.client = MongoClient(
                self.mongo_uri,
                serverSelectionTimeoutMS=3000
            )
            self.client.admin.command("ping")
            self.database = self.client[self.database_name]
            return True

        except ServerSelectionTimeoutError:
            print("MongoDB connection failed: server selection timeout.")
            return False

        except PyMongoError as error:
            print(f"MongoDB connection failed: {error}")
            return False

    def is_connected(self) -> bool:
        return self.database is not None

    def get_collection(self, collection_name: str):
        if self.database is None:
            raise RuntimeError("MongoDB is not connected.")

        return self.database[collection_name]

    def save_scan_result(self, scan_result: Dict[str, Any]) -> Optional[str]:
        if self.database is None:
            print("MongoDB unavailable. Scan result was not stored.")
            return None

        scan_result["stored_at"] = datetime.now(timezone.utc).isoformat()

        collection = self.get_collection("daily_scans")
        result = collection.insert_one(scan_result)

        return str(result.inserted_id)

    def get_latest_scan(self, project_id: str) -> Optional[Dict[str, Any]]:
        if self.database is None:
            print("MongoDB unavailable. Cannot load previous scan.")
            return None

        collection = self.get_collection("daily_scans")

        return collection.find_one(
            {
                "project_id": project_id,
                "scan_status": "completed"
            },
            sort=[("generated_at", DESCENDING)]
        )

    def save_daily_diff(self, diff_result: Dict[str, Any]) -> Optional[str]:
        if self.database is None:
            print("MongoDB unavailable. Daily diff was not stored.")
            return None

        diff_result["stored_at"] = datetime.now(timezone.utc).isoformat()

        collection = self.get_collection("daily_diffs")
        result = collection.insert_one(diff_result)

        return str(result.inserted_id)

    def save_event(self, event: Dict[str, Any]) -> Optional[str]:
        if self.database is None:
            print("MongoDB unavailable. Event was not stored.")
            return None

        event["stored_at"] = datetime.now(timezone.utc).isoformat()

        collection = self.get_collection("events")
        result = collection.insert_one(event)

        return str(result.inserted_id)

    def close(self):
        if self.client is not None:
            self.client.close()