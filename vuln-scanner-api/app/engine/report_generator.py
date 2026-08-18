import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional


class ReportGenerator:
    """
    Generate a structured Daily Scan report.
    The report is saved as a JSON file and can be returned to n8n.
    """

    def __init__(self):
        self.report_dir = Path("app/reports")
        self.report_dir.mkdir(parents=True, exist_ok=True)

    def generate_daily_scan_report(
        self,
        scan_result: Dict[str, Any],
        diff_result: Dict[str, Any],
        mongo_scan_id: Optional[str] = None,
        mongo_diff_id: Optional[str] = None
    ) -> Dict[str, Any]:

        summary = diff_result.get("summary", {})

        report = {
            "event_type": "DAILY_SCAN_REPORT_GENERATED",
            "scan_id": scan_result.get("scan_id"),
            "project_id": scan_result.get("project_id"),
            "project_name": scan_result.get("project_name"),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "scan_status": scan_result.get("scan_status", "completed"),

            "summary": {
                "total_vulnerabilities": scan_result.get("total_vulnerabilities", 0),
                "new_vulnerabilities": summary.get("new_vulnerabilities", 0),
                "existing_vulnerabilities": summary.get("existing_vulnerabilities", 0),
                "patched_vulnerabilities": summary.get("patched_vulnerabilities", 0),
                "critical_new_vulnerabilities": summary.get("critical_new_vulnerabilities", 0),
                "high_new_vulnerabilities": summary.get("high_new_vulnerabilities", 0),
                "max_risk_score": scan_result.get("max_risk_score", 0),
                "max_new_risk_score": summary.get("max_new_risk_score", 0),
                "alert_required": summary.get("alert_required", False),
                "notification_required": summary.get("notification_required", False)
            },

            "risk": {
                "risk_level": scan_result.get("risk_level", "LOW"),
                "recommended_action": self.recommended_action(summary)
            },

            "events": diff_result.get("events", []),

            "details": {
                "new_vulnerabilities": diff_result.get("new_vulnerabilities", []),
                "existing_vulnerabilities": diff_result.get("existing_vulnerabilities", []),
                "patched_vulnerabilities": diff_result.get("patched_vulnerabilities", []),
                "package_changes": diff_result.get("package_changes", [])
            },

            "storage": {
                "mongo_scan_id": mongo_scan_id,
                "mongo_diff_id": mongo_diff_id
            }
        }

        report_path = self.save_report(report)
        report["report_path"] = str(report_path)

        return report

    def recommended_action(self, summary: Dict[str, Any]) -> str:
        if summary.get("critical_new_vulnerabilities", 0) > 0:
            return "Create urgent incident and assign remediation."

        if summary.get("max_new_risk_score", 0) >= 80:
            return "Create critical alert and prioritize remediation."

        if summary.get("high_new_vulnerabilities", 0) > 0:
            return "Notify technical team and plan correction."

        if summary.get("new_vulnerabilities", 0) > 0:
            return "Review new vulnerabilities in the daily report."

        return "No immediate action required."

    def save_report(self, report: Dict[str, Any]) -> Path:
        scan_id = report.get("scan_id", "daily-scan")
        report_path = self.report_dir / f"{scan_id}.json"

        with report_path.open("w", encoding="utf-8") as file:
            json.dump(report, file, indent=2)

        return report_path