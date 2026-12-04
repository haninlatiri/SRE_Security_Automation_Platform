from pathlib import Path
from typing import Any, Dict, List

from app.scanners.scanner_utils import ScannerUtils


class PythonDependencyScanner:
    """
    Real Python dependency scanner based on pip-audit.

    Responsibilities:
    - detect requirements.txt
    - execute pip-audit
    - parse pip-audit JSON output
    - extract Python dependency vulnerabilities
    """

    def __init__(self):
        self.scanner_name = "pip-audit"
        self.tool_name = "pip-audit"

    def scan(self, project_path: str) -> Dict[str, Any]:
        if not ScannerUtils.command_exists(self.tool_name):
            return ScannerUtils.build_tool_unavailable_result(
                scanner_name=self.scanner_name,
                tool_name=self.tool_name
            )

        requirements_file = self.find_requirements_file(project_path)

        if requirements_file is None:
            return ScannerUtils.build_file_missing_result(
                scanner_name=self.scanner_name,
                file_name="requirements.txt",
                project_path=project_path
            )

        command = [
            self.tool_name,
            "-r",
            str(requirements_file),
            "-f",
            "json"
        ]

        command_result = ScannerUtils.run_command(
            command=command,
            working_directory=project_path,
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
            "requirements_file": str(requirements_file),
            "command": command,
            "return_code": command_result.get("return_code"),
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "raw_output": parsed_output.get("data", {}),
            "stdout_parse_error": parsed_output.get("error"),
            "stderr": command_result.get("stderr"),
            "error": None if parsed_output.get("parsed") else command_result.get("stderr")
        }

    def find_requirements_file(self, project_path: str):
        project = Path(project_path)

        possible_files = [
            project / "requirements.txt",
            project / "vuln-scanner-api" / "requirements.txt",
            project / "service-reliability-monitor" / "requirements.txt"
        ]

        for file_path in possible_files:
            if file_path.exists():
                return file_path

        return None

    def extract_vulnerabilities(self, pip_audit_output: Dict[str, Any]) -> List[Dict[str, Any]]:
        vulnerabilities = []

        dependencies = pip_audit_output.get("dependencies", [])

        for dependency in dependencies:
            package_name = dependency.get("name")
            installed_version = dependency.get("version")
            vulns = dependency.get("vulns", [])

            for vulnerability in vulns:
                fix_versions = vulnerability.get("fix_versions", [])

                vulnerabilities.append({
                    "source": "pip-audit",
                    "scanner": self.scanner_name,
                    "type": "python_dependency_vulnerability",
                    "package": package_name,
                    "current_version": installed_version,
                    "vulnerability_id": vulnerability.get("id"),
                    "aliases": vulnerability.get("aliases", []),
                    "description": vulnerability.get("description"),
                    "severity": "UNKNOWN",
                    "cvss": None,
                    "fix_available": len(fix_versions) > 0,
                    "fixed_versions": fix_versions,
                    "dependency_type": "python_dependency",
                    "package_status": "existing_package",
                    "raw_vulnerability": vulnerability
                })

        return vulnerabilities