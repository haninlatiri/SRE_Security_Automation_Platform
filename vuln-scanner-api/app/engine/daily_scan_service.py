import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.database.mongo_client import MongoClientManager
from app.engine.daily_diff_engine import DailyDiffEngine
from app.engine.report_generator import ReportGenerator
from app.normalizers.vulnerability_normalizer import VulnerabilityNormalizer
from app.scanners.python_dependency_scanner import PythonDependencyScanner
from app.scanners.node_dependency_scanner import NodeDependencyScanner
from app.scanners.trivy_scanner import TrivyScanner

class DailyScanService:
    """
    Daily Scan Service

    This service is called by the /daily-scan endpoint.
    It loads configured projects, performs a daily vulnerability scan,
    calculates risk scores, compares results with previous scans,
    stores results in MongoDB, and generates reports for n8n.
    """

    def __init__(self):
        self.config_path = Path("app/config/projects.json")
        self.mongo = MongoClientManager()
        self.diff_engine = DailyDiffEngine()
        self.report_generator = ReportGenerator()
        self.python_scanner = PythonDependencyScanner()
        self.node_scanner = NodeDependencyScanner()
        self.trivy_scanner = TrivyScanner()
        self.vulnerability_normalizer = VulnerabilityNormalizer()
        self.mongo_connected = self.mongo.connect()

    def load_projects(self) -> List[Dict[str, Any]]:
        if not self.config_path.exists():
            raise FileNotFoundError(f"Project configuration not found: {self.config_path}")

        with self.config_path.open("r", encoding="utf-8") as file:
            data = json.load(file)

        projects = data.get("projects", [])

        if not isinstance(projects, list):
            return []

        return [
            project for project in projects
            if project.get("scan_enabled", True)
        ]

    def run_daily_scan(self) -> Dict[str, Any]:
        projects = self.load_projects()
        project_reports = []

        for project in projects:
            project_report = self.scan_project(project)
            project_reports.append(project_report)

        global_summary = self.build_global_summary(project_reports)

        return {
            "event_type": "DAILY_SCAN_COMPLETED",
            "status": "completed",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "projects_scanned": len(project_reports),
            "summary": global_summary,
            "projects": project_reports
        }

    def scan_project(self, project: Dict[str, Any]) -> Dict[str, Any]:
        scan_result = self.build_scan_result(project)

        previous_scan = None
        mongo_scan_id = None
        mongo_diff_id = None

        if self.mongo_connected:
            previous_scan = self.mongo.get_latest_scan(project.get("project_id"))

        diff_result = self.diff_engine.compare(
            current_scan=scan_result,
            previous_scan=previous_scan
        )

        if self.mongo_connected:
            mongo_scan_id = self.mongo.save_scan_result(scan_result)
            mongo_diff_id = self.mongo.save_daily_diff(diff_result)

            for event in diff_result.get("events", []):
                self.mongo.save_event({
                    "project_id": project.get("project_id"),
                    "project_name": project.get("name"),
                    "scan_id": scan_result.get("scan_id"),
                    **event
                })

        report = self.report_generator.generate_daily_scan_report(
            scan_result=scan_result,
            diff_result=diff_result,
            mongo_scan_id=mongo_scan_id,
            mongo_diff_id=mongo_diff_id
        )

        return report

    def build_scan_result(self, project: Dict[str, Any]) -> Dict[str, Any]:
        vulnerabilities = self.detect_vulnerabilities(project)

        scored_vulnerabilities = [
            self.calculate_risk_score(vulnerability, project)
            for vulnerability in vulnerabilities
        ]

        max_risk_score = max(
            [vulnerability.get("risk_score", 0) for vulnerability in scored_vulnerabilities],
            default=0
        )

        severity_counts = self.build_severity_counts(scored_vulnerabilities)

        scan_id = self.generate_scan_id(project.get("project_id", "project"))

        return {
            "event_type": "DAILY_SCAN_PROJECT_COMPLETED",
            "scan_id": scan_id,
            "project_id": project.get("project_id"),
            "project_name": project.get("name"),
            "project_path": project.get("path"),
            "environment": project.get("environment"),
            "exposure": project.get("exposure"),
            "service_criticality": project.get("service_criticality"),
            "technologies": project.get("technologies", []),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "scan_status": "completed",
            "total_vulnerabilities": len(scored_vulnerabilities),
            "severity_counts": severity_counts,
            "max_risk_score": max_risk_score,
            "risk_level": self.risk_level(max_risk_score),
            "vulnerabilities": scored_vulnerabilities
        }

    def detect_vulnerabilities(
        self,
        project: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        Detect vulnerabilities using the configured scanners.

        Demo mode:
        - returns one controlled fake vulnerability

        Real mode:
        - pip-audit for Python
        - npm audit for Node.js
        - Trivy for filesystem vulnerabilities, secrets and misconfigurations
        - normalization and deduplication
        """

        demo_mode = (
            os.getenv(
                "DAILY_SCAN_DEMO_MODE",
                "false"
            ).lower()
            == "true"
        )

        # -----------------------------------------------------
        # Demo mode
        # -----------------------------------------------------

        if demo_mode:
            return [
                {
                    "source": "daily-scan-demo",
                    "type": "dependency_vulnerability",
                    "package": "demo-package",
                    "current_version": "1.0.0",
                    "vulnerability_id": "CVE-DEMO-0001",
                    "severity": "HIGH",
                    "cvss": 7.5,
                    "fix_available": True,
                    "fixed_version": "1.0.1"
                }
            ]

        # -----------------------------------------------------
        # Real scan mode
        # -----------------------------------------------------

        project_path = project.get("path")

        if not project_path:
            raise ValueError(
                f"Project path is missing for "
                f"{project.get('project_id')}"
            )

        technologies = {
            str(technology).lower()
            for technology in project.get(
                "technologies",
                []
            )
        }

        scanner_results = []

        # -----------------------------------------------------
        # Python dependencies
        # -----------------------------------------------------

        if "python" in technologies:
            python_result = self.python_scanner.scan(
                project_path
            )

            scanner_results.append(
                python_result
            )

        # -----------------------------------------------------
        # Node.js dependencies
        # -----------------------------------------------------

        if "node" in technologies:
            node_result = self.node_scanner.scan(
                project_path
            )

            scanner_results.append(
                node_result
            )

        # -----------------------------------------------------
        # Trivy filesystem scan
        # -----------------------------------------------------

        trivy_result = self.trivy_scanner.scan(
            project_path
        )

        scanner_results.append(
            trivy_result
        )

        # -----------------------------------------------------
        # Normalize + deduplicate scanner results
        # -----------------------------------------------------

        normalized_result = (
            self.vulnerability_normalizer
            .normalize_scan_results(
                scanner_results=scanner_results,
                project=project
            )
        )

        return normalized_result.get(
            "vulnerabilities",
            []
        )
    def calculate_risk_score(
        self,
        vulnerability: Dict[str, Any],
        project: Dict[str, Any]
    ) -> Dict[str, Any]:

        technical_score, scoring_method = self.technical_severity_score(vulnerability)

        exploitability = 0

        environment = {
            "production": 10,
            "staging": 5,
            "preproduction": 5,
            "development": 2,
            "local": 0,
            "test": 0
        }.get(project.get("environment", "development"), 2)

        exposure = {
            "public": 15,
            "internet": 15,
            "internal": 8,
            "private": 0,
            "not_exposed": 0
        }.get(project.get("exposure", "internal"), 8)

        service_criticality = {
            "critical": 10,
            "high": 8,
            "medium": 5,
            "low": 2
        }.get(project.get("service_criticality", "medium"), 5)

        dependency_type = 8
        package_status = 6
        remediation = 1 if vulnerability.get("fix_available") else 4

        final_score = (
            technical_score
            + exploitability
            + environment
            + exposure
            + service_criticality
            + dependency_type
            + package_status
            + remediation
        )

        final_score = round(min(final_score, 100), 2)

        vulnerability["scoring"] = {
            "technical_severity": technical_score,
            "technical_severity_method": scoring_method,
            "exploitability": exploitability,
            "environment": environment,
            "exposure": exposure,
            "service_criticality": service_criticality,
            "dependency_type": dependency_type,
            "package_status": package_status,
            "remediation": remediation
        }

        vulnerability["risk_score"] = final_score
        vulnerability["risk_level"] = self.risk_level(final_score)

        return vulnerability

    def technical_severity_score(self, vulnerability: Dict[str, Any]):
        cvss = vulnerability.get("cvss")

        if cvss is not None:
            return round(min(float(cvss) * 3, 30), 2), "cvss"

        severity = self.normalize_severity(vulnerability.get("severity"))

        severity_score = {
            "CRITICAL": 30,
            "HIGH": 24,
            "MEDIUM": 12,
            "LOW": 5,
            "UNKNOWN": 3
        }

        return severity_score.get(severity, 3), "severity_fallback"

    def normalize_severity(self, severity: Optional[str]) -> str:
        if not severity:
            return "UNKNOWN"

        severity = severity.upper()

        if severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            return severity

        return "UNKNOWN"

    def risk_level(self, score: float) -> str:
        if score >= 80:
            return "CRITICAL"
        if score >= 60:
            return "HIGH"
        if score >= 40:
            return "MEDIUM"
        return "LOW"

    def build_severity_counts(
        self,
        vulnerabilities: List[Dict[str, Any]]
    ) -> Dict[str, int]:

        counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "UNKNOWN": 0
        }

        for vulnerability in vulnerabilities:
            severity = self.normalize_severity(vulnerability.get("severity"))
            counts[severity] += 1

        return counts

    def build_global_summary(
        self,
        project_reports: List[Dict[str, Any]]
    ) -> Dict[str, Any]:

        total_vulnerabilities = 0
        total_new_vulnerabilities = 0
        total_critical_new = 0
        total_high_new = 0
        max_risk_score = 0
        alert_required = False
        notification_required = False

        for report in project_reports:
            summary = report.get("summary", {})

            total_vulnerabilities += summary.get("total_vulnerabilities", 0)
            total_new_vulnerabilities += summary.get("new_vulnerabilities", 0)
            total_critical_new += summary.get("critical_new_vulnerabilities", 0)
            total_high_new += summary.get("high_new_vulnerabilities", 0)

            max_risk_score = max(
                max_risk_score,
                summary.get("max_risk_score", 0),
                summary.get("max_new_risk_score", 0)
            )

            if summary.get("alert_required"):
                alert_required = True

            if summary.get("notification_required"):
                notification_required = True

        return {
            "total_vulnerabilities": total_vulnerabilities,
            "new_vulnerabilities": total_new_vulnerabilities,
            "critical_new_vulnerabilities": total_critical_new,
            "high_new_vulnerabilities": total_high_new,
            "max_risk_score": max_risk_score,
            "risk_level": self.risk_level(max_risk_score),
            "alert_required": alert_required,
            "notification_required": notification_required
        }

    def generate_scan_id(self, project_id: str) -> str:
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        return f"daily-scan-{project_id}-{timestamp}"