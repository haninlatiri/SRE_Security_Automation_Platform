from pathlib import Path
from typing import Any, Dict, List, Optional

from app.scanners.scanner_utils import ScannerUtils


class NodeDependencyScanner:
    """
    Real Node.js dependency scanner based on npm audit.

    Responsibilities:
    - detect package-lock.json
    - execute npm audit
    - parse npm audit JSON output
    - extract Node.js dependency vulnerabilities
    """

    def __init__(self):
        self.scanner_name = "npm-audit"
        self.tool_name = "npm"

    def scan(self, project_path: str) -> Dict[str, Any]:
        if not ScannerUtils.command_exists(self.tool_name):
            return ScannerUtils.build_tool_unavailable_result(
                scanner_name=self.scanner_name,
                tool_name=self.tool_name
            )

        node_project_path = self.find_node_project_path(project_path)

        if node_project_path is None:
            return ScannerUtils.build_file_missing_result(
                scanner_name=self.scanner_name,
                file_name="package-lock.json",
                project_path=project_path
            )

        command = [
            self.tool_name,
            "audit",
            "--json"
        ]

        command_result = ScannerUtils.run_command(
            command=command,
            working_directory=str(node_project_path),
            timeout_seconds=180
        )

        parsed_output = ScannerUtils.parse_json_output(command_result.get("stdout", ""))

        vulnerabilities = []

        if parsed_output.get("parsed"):
            vulnerabilities = self.extract_vulnerabilities(parsed_output.get("data", {}))

        return {
            "scanner": self.scanner_name,
            "timestamp": ScannerUtils.current_timestamp(),
            "success": parsed_output.get("parsed", False),
            "tool_available": True,
            "scan_skipped": False,
            "project_path": project_path,
            "node_project_path": str(node_project_path),
            "command": command,
            "return_code": command_result.get("return_code"),
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "raw_output": parsed_output.get("data", {}),
            "stdout_parse_error": parsed_output.get("error"),
            "stderr": command_result.get("stderr"),
            "error": None if parsed_output.get("parsed") else command_result.get("stderr")
        }

    def find_node_project_path(self, project_path: str) -> Optional[Path]:
        project = Path(project_path)

        possible_paths = [
            project,
            project / "frontend",
            project / "backend",
            project / "client",
            project / "server",
            project / "app"
        ]

        for path in possible_paths:
            package_json = path / "package.json"
            package_lock = path / "package-lock.json"

            if package_json.exists() and package_lock.exists():
                return path

        return None

    def extract_vulnerabilities(self, npm_audit_output: Dict[str, Any]) -> List[Dict[str, Any]]:
        vulnerabilities = []

        if "vulnerabilities" in npm_audit_output:
            vulnerabilities.extend(
                self.extract_from_vulnerabilities_object(npm_audit_output)
            )

        if "advisories" in npm_audit_output:
            vulnerabilities.extend(
                self.extract_from_legacy_advisories(npm_audit_output)
            )

        return vulnerabilities

    def extract_from_vulnerabilities_object(
        self,
        npm_audit_output: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        vulnerabilities = []

        npm_vulnerabilities = npm_audit_output.get("vulnerabilities", {})

        for package_name, vulnerability_data in npm_vulnerabilities.items():
            via_entries = vulnerability_data.get("via", [])

            for via_entry in via_entries:
                if isinstance(via_entry, str):
                    vulnerabilities.append({
                        "source": "npm-audit",
                        "scanner": self.scanner_name,
                        "type": "node_dependency_vulnerability",
                        "package": package_name,
                        "current_version": vulnerability_data.get("range"),
                        "vulnerability_id": via_entry,
                        "aliases": [],
                        "title": via_entry,
                        "description": None,
                        "severity": self.normalize_severity(
                            vulnerability_data.get("severity")
                        ),
                        "cvss": None,
                        "fix_available": self.has_fix_available(
                            vulnerability_data.get("fixAvailable")
                        ),
                        "fixed_versions": [],
                        "dependency_type": "node_dependency",
                        "package_status": "existing_package",
                        "raw_vulnerability": vulnerability_data
                    })

                elif isinstance(via_entry, dict):
                    vulnerabilities.append({
                        "source": "npm-audit",
                        "scanner": self.scanner_name,
                        "type": "node_dependency_vulnerability",
                        "package": package_name,
                        "current_version": vulnerability_data.get("range"),
                        "vulnerability_id": via_entry.get("source"),
                        "aliases": via_entry.get("cves", []),
                        "title": via_entry.get("title"),
                        "description": via_entry.get("url"),
                        "severity": self.normalize_severity(
                            via_entry.get("severity", vulnerability_data.get("severity"))
                        ),
                        "cvss": self.extract_cvss_score(via_entry),
                        "fix_available": self.has_fix_available(
                            vulnerability_data.get("fixAvailable")
                        ),
                        "fixed_versions": [],
                        "dependency_type": "node_dependency",
                        "package_status": "existing_package",
                        "raw_vulnerability": via_entry
                    })

        return vulnerabilities

    def extract_from_legacy_advisories(
        self,
        npm_audit_output: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        vulnerabilities = []

        advisories = npm_audit_output.get("advisories", {})

        for advisory_id, advisory in advisories.items():
            vulnerabilities.append({
                "source": "npm-audit",
                "scanner": self.scanner_name,
                "type": "node_dependency_vulnerability",
                "package": advisory.get("module_name"),
                "current_version": advisory.get("vulnerable_versions"),
                "vulnerability_id": advisory.get("cve") or advisory_id,
                "aliases": advisory.get("cves", []),
                "title": advisory.get("title"),
                "description": advisory.get("overview"),
                "severity": self.normalize_severity(advisory.get("severity")),
                "cvss": advisory.get("cvss", {}).get("score"),
                "fix_available": advisory.get("patched_versions") not in [None, "", "<0.0.0"],
                "fixed_versions": [advisory.get("patched_versions")],
                "dependency_type": "node_dependency",
                "package_status": "existing_package",
                "raw_vulnerability": advisory
            })

        return vulnerabilities

    def normalize_severity(self, severity: Any) -> str:
        if severity is None:
            return "UNKNOWN"

        severity_value = str(severity).upper()

        mapping = {
            "CRITICAL": "CRITICAL",
            "HIGH": "HIGH",
            "MODERATE": "MEDIUM",
            "MEDIUM": "MEDIUM",
            "LOW": "LOW",
            "INFO": "LOW"
        }

        return mapping.get(severity_value, "UNKNOWN")

    def extract_cvss_score(self, vulnerability: Dict[str, Any]):
        cvss = vulnerability.get("cvss")

        if isinstance(cvss, dict):
            return cvss.get("score")

        return None

    def has_fix_available(self, fix_available: Any) -> bool:
        if isinstance(fix_available, bool):
            return fix_available

        if isinstance(fix_available, dict):
            return True

        return False