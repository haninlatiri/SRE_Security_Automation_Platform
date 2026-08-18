from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


class DailyDiffEngine:
    """
    Compare the current daily scan with the previous scan stored in MongoDB.

    Main detections:
    - new vulnerabilities
    - existing vulnerabilities
    - patched vulnerabilities
    - package version changes
    - added packages
    - removed packages
    """

    def build_vulnerability_key(self, vulnerability: Dict[str, Any]) -> Tuple[str, str, str]:
        return (
            str(vulnerability.get("source", "unknown")),
            str(vulnerability.get("package", "unknown")),
            str(vulnerability.get("vulnerability_id", "unknown"))
        )

    def build_package_key(self, vulnerability: Dict[str, Any]) -> Tuple[str, str]:
        return (
            str(vulnerability.get("source", "unknown")),
            str(vulnerability.get("package", "unknown"))
        )

    def extract_vulnerabilities(self, scan: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not scan:
            return []

        vulnerabilities = scan.get("vulnerabilities", [])

        if not isinstance(vulnerabilities, list):
            return []

        return vulnerabilities

    def build_vulnerability_map(
        self,
        vulnerabilities: List[Dict[str, Any]]
    ) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
        vulnerability_map = {}

        for vulnerability in vulnerabilities:
            key = self.build_vulnerability_key(vulnerability)
            vulnerability_map[key] = vulnerability

        return vulnerability_map

    def build_package_version_map(
        self,
        vulnerabilities: List[Dict[str, Any]]
    ) -> Dict[Tuple[str, str], str]:
        package_versions = {}

        for vulnerability in vulnerabilities:
            key = self.build_package_key(vulnerability)
            version = vulnerability.get("current_version")

            if version:
                package_versions[key] = str(version)

        return package_versions

    def compare(
        self,
        current_scan: Dict[str, Any],
        previous_scan: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        current_vulnerabilities = self.extract_vulnerabilities(current_scan)
        previous_vulnerabilities = self.extract_vulnerabilities(previous_scan)

        current_vuln_map = self.build_vulnerability_map(current_vulnerabilities)
        previous_vuln_map = self.build_vulnerability_map(previous_vulnerabilities)

        current_keys = set(current_vuln_map.keys())
        previous_keys = set(previous_vuln_map.keys())

        new_keys = current_keys - previous_keys
        existing_keys = current_keys & previous_keys
        patched_keys = previous_keys - current_keys

        new_vulnerabilities = [
            current_vuln_map[key] for key in new_keys
        ]

        existing_vulnerabilities = [
            current_vuln_map[key] for key in existing_keys
        ]

        patched_vulnerabilities = [
            previous_vuln_map[key] for key in patched_keys
        ]

        package_changes = self.detect_package_changes(
            current_vulnerabilities,
            previous_vulnerabilities
        )

        max_new_risk_score = max(
            [vulnerability.get("risk_score", 0) for vulnerability in new_vulnerabilities],
            default=0
        )

        critical_new_vulnerabilities = [
            vulnerability for vulnerability in new_vulnerabilities
            if vulnerability.get("risk_level") == "CRITICAL"
            or vulnerability.get("severity") == "CRITICAL"
        ]

        high_new_vulnerabilities = [
            vulnerability for vulnerability in new_vulnerabilities
            if vulnerability.get("risk_level") == "HIGH"
            or vulnerability.get("severity") == "HIGH"
        ]

        first_scan = previous_scan is None

        alert_required = (
            len(critical_new_vulnerabilities) > 0
            or max_new_risk_score >= 80
        )

        notification_required = (
            alert_required
            or len(high_new_vulnerabilities) > 0
            or max_new_risk_score >= 60
        )

        diff_result = {
            "event_type": "DAILY_DIFF_COMPLETED",
            "project_id": current_scan.get("project_id"),
            "project_name": current_scan.get("project_name"),
            "current_scan_id": current_scan.get("scan_id"),
            "previous_scan_id": previous_scan.get("scan_id") if previous_scan else None,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "first_scan": first_scan,
            "summary": {
                "current_total_vulnerabilities": len(current_vulnerabilities),
                "previous_total_vulnerabilities": len(previous_vulnerabilities),
                "new_vulnerabilities": len(new_vulnerabilities),
                "existing_vulnerabilities": len(existing_vulnerabilities),
                "patched_vulnerabilities": len(patched_vulnerabilities),
                "package_changes": len(package_changes),
                "critical_new_vulnerabilities": len(critical_new_vulnerabilities),
                "high_new_vulnerabilities": len(high_new_vulnerabilities),
                "max_new_risk_score": max_new_risk_score,
                "alert_required": alert_required,
                "notification_required": notification_required
            },
            "events": self.build_events(
                first_scan=first_scan,
                new_vulnerabilities=new_vulnerabilities,
                existing_vulnerabilities=existing_vulnerabilities,
                patched_vulnerabilities=patched_vulnerabilities,
                package_changes=package_changes
            ),
            "new_vulnerabilities": new_vulnerabilities,
            "existing_vulnerabilities": existing_vulnerabilities,
            "patched_vulnerabilities": patched_vulnerabilities,
            "package_changes": package_changes
        }

        return diff_result

    def detect_package_changes(
        self,
        current_vulnerabilities: List[Dict[str, Any]],
        previous_vulnerabilities: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        current_packages = self.build_package_version_map(current_vulnerabilities)
        previous_packages = self.build_package_version_map(previous_vulnerabilities)

        current_package_keys = set(current_packages.keys())
        previous_package_keys = set(previous_packages.keys())

        added_packages = current_package_keys - previous_package_keys
        removed_packages = previous_package_keys - current_package_keys
        common_packages = current_package_keys & previous_package_keys

        changes = []

        for key in added_packages:
            source, package = key
            changes.append({
                "event_type": "PACKAGE_ADDED",
                "source": source,
                "package": package,
                "current_version": current_packages.get(key),
                "previous_version": None
            })

        for key in removed_packages:
            source, package = key
            changes.append({
                "event_type": "PACKAGE_REMOVED",
                "source": source,
                "package": package,
                "current_version": None,
                "previous_version": previous_packages.get(key)
            })

        for key in common_packages:
            current_version = current_packages.get(key)
            previous_version = previous_packages.get(key)

            if current_version != previous_version:
                source, package = key
                changes.append({
                    "event_type": "PACKAGE_VERSION_CHANGED",
                    "source": source,
                    "package": package,
                    "current_version": current_version,
                    "previous_version": previous_version
                })

        return changes

    def build_events(
        self,
        first_scan: bool,
        new_vulnerabilities: List[Dict[str, Any]],
        existing_vulnerabilities: List[Dict[str, Any]],
        patched_vulnerabilities: List[Dict[str, Any]],
        package_changes: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        events = []

        if first_scan:
            events.append({
                "event_type": "BASELINE_SCAN_CREATED",
                "message": "No previous scan found. Current scan is used as baseline."
            })

        for vulnerability in new_vulnerabilities:
            events.append({
                "event_type": "NEW_VULNERABILITY_DETECTED",
                "package": vulnerability.get("package"),
                "vulnerability_id": vulnerability.get("vulnerability_id"),
                "severity": vulnerability.get("severity"),
                "risk_score": vulnerability.get("risk_score"),
                "risk_level": vulnerability.get("risk_level")
            })

        for vulnerability in existing_vulnerabilities:
            events.append({
                "event_type": "EXISTING_VULNERABILITY_FOUND",
                "package": vulnerability.get("package"),
                "vulnerability_id": vulnerability.get("vulnerability_id"),
                "severity": vulnerability.get("severity"),
                "risk_score": vulnerability.get("risk_score"),
                "risk_level": vulnerability.get("risk_level")
            })

        for vulnerability in patched_vulnerabilities:
            events.append({
                "event_type": "VULNERABILITY_PATCHED",
                "package": vulnerability.get("package"),
                "vulnerability_id": vulnerability.get("vulnerability_id"),
                "severity": vulnerability.get("severity")
            })

        events.extend(package_changes)

        return events