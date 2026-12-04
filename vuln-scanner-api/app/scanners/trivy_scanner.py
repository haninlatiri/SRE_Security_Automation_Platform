from typing import Any, Dict, List

from app.scanners.scanner_utils import ScannerUtils


class TrivyScanner:
    """
    Real filesystem scanner based on Trivy.

    Responsibilities:
    - execute Trivy filesystem scan
    - detect vulnerabilities
    - detect secrets
    - detect misconfigurations
    - parse Trivy JSON output
    - extract findings into a standardized format
    """

    def __init__(self):
        self.scanner_name = "trivy"
        self.tool_name = "trivy"

    def scan(self, project_path: str) -> Dict[str, Any]:
        if not ScannerUtils.command_exists(self.tool_name):
            return ScannerUtils.build_tool_unavailable_result(
                scanner_name=self.scanner_name,
                tool_name=self.tool_name
            )

        command = [
            self.tool_name,
            "fs",
            "--scanners",
            "vuln,secret,misconfig",
            "--format",
            "json",
            project_path
        ]

        command_result = ScannerUtils.run_command(
            command=command,
            working_directory=project_path,
            timeout_seconds=300
        )

        parsed_output = ScannerUtils.parse_json_output(
            command_result.get("stdout", "")
        )

        findings = []

        if parsed_output.get("parsed"):
            findings = self.extract_findings(parsed_output.get("data", {}))

        return {
            "scanner": self.scanner_name,
            "timestamp": ScannerUtils.current_timestamp(),
            "success": parsed_output.get("parsed", False),
            "tool_available": True,
            "scan_skipped": False,
            "project_path": project_path,
            "command": command,
            "return_code": command_result.get("return_code"),
            "vulnerabilities": findings,
            "vulnerability_count": len(findings),
            "raw_output": parsed_output.get("data", {}),
            "stdout_parse_error": parsed_output.get("error"),
            "stderr": command_result.get("stderr"),
            "error": None if parsed_output.get("parsed") else command_result.get("stderr")
        }

    def extract_findings(self, trivy_output: Dict[str, Any]) -> List[Dict[str, Any]]:
        findings = []

        results = trivy_output.get("Results", [])

        for result in results:
            target = result.get("Target")
            result_type = result.get("Type")

            findings.extend(
                self.extract_vulnerabilities(
                    target=target,
                    result_type=result_type,
                    result=result
                )
            )

            findings.extend(
                self.extract_secrets(
                    target=target,
                    result_type=result_type,
                    result=result
                )
            )

            findings.extend(
                self.extract_misconfigurations(
                    target=target,
                    result_type=result_type,
                    result=result
                )
            )

        return findings

    def extract_vulnerabilities(
        self,
        target: str,
        result_type: str,
        result: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        vulnerabilities = []

        for vulnerability in result.get("Vulnerabilities", []):
            vulnerabilities.append({
                "source": "trivy",
                "scanner": self.scanner_name,
                "type": "filesystem_vulnerability",
                "target": target,
                "result_type": result_type,
                "package": vulnerability.get("PkgName"),
                "current_version": vulnerability.get("InstalledVersion"),
                "vulnerability_id": vulnerability.get("VulnerabilityID"),
                "aliases": vulnerability.get("References", []),
                "title": vulnerability.get("Title"),
                "description": vulnerability.get("Description"),
                "severity": self.normalize_severity(
                    vulnerability.get("Severity")
                ),
                "cvss": self.extract_cvss_score(vulnerability),
                "fix_available": vulnerability.get("FixedVersion") not in [None, ""],
                "fixed_versions": [vulnerability.get("FixedVersion")]
                if vulnerability.get("FixedVersion") else [],
                "dependency_type": "filesystem_dependency",
                "package_status": "existing_package",
                "raw_vulnerability": vulnerability
            })

        return vulnerabilities

    def extract_secrets(
        self,
        target: str,
        result_type: str,
        result: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        secrets = []

        for secret in result.get("Secrets", []):
            secrets.append({
                "source": "trivy",
                "scanner": self.scanner_name,
                "type": "secret_detected",
                "target": target,
                "result_type": result_type,
                "package": None,
                "current_version": None,
                "vulnerability_id": secret.get("RuleID"),
                "aliases": [],
                "title": secret.get("Title"),
                "description": secret.get("Category"),
                "severity": self.normalize_severity(
                    secret.get("Severity")
                ),
                "cvss": None,
                "fix_available": False,
                "fixed_versions": [],
                "dependency_type": "secret",
                "package_status": "not_applicable",
                "start_line": secret.get("StartLine"),
                "end_line": secret.get("EndLine"),
                "raw_vulnerability": secret
            })

        return secrets

    def extract_misconfigurations(
        self,
        target: str,
        result_type: str,
        result: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        misconfigurations = []

        for misconfiguration in result.get("Misconfigurations", []):
            misconfigurations.append({
                "source": "trivy",
                "scanner": self.scanner_name,
                "type": "misconfiguration",
                "target": target,
                "result_type": result_type,
                "package": None,
                "current_version": None,
                "vulnerability_id": misconfiguration.get("ID"),
                "aliases": [],
                "title": misconfiguration.get("Title"),
                "description": misconfiguration.get("Description"),
                "severity": self.normalize_severity(
                    misconfiguration.get("Severity")
                ),
                "cvss": None,
                "fix_available": False,
                "fixed_versions": [],
                "dependency_type": "misconfiguration",
                "package_status": "not_applicable",
                "raw_vulnerability": misconfiguration
            })

        return misconfigurations

    def normalize_severity(self, severity: Any) -> str:
        if severity is None:
            return "UNKNOWN"

        severity_value = str(severity).upper()

        mapping = {
            "CRITICAL": "CRITICAL",
            "HIGH": "HIGH",
            "MEDIUM": "MEDIUM",
            "MODERATE": "MEDIUM",
            "LOW": "LOW",
            "UNKNOWN": "UNKNOWN"
        }

        return mapping.get(severity_value, "UNKNOWN")

    def extract_cvss_score(self, vulnerability: Dict[str, Any]):
        cvss = vulnerability.get("CVSS", {})

        if not isinstance(cvss, dict):
            return None

        preferred_sources = [
            "nvd",
            "redhat",
            "ghsa",
            "vendor"
        ]

        for source in preferred_sources:
            source_data = cvss.get(source)

            if isinstance(source_data, dict):
                v3_score = source_data.get("V3Score")
                v2_score = source_data.get("V2Score")

                if v3_score is not None:
                    return v3_score

                if v2_score is not None:
                    return v2_score

        for source_data in cvss.values():
            if isinstance(source_data, dict):
                if source_data.get("V3Score") is not None:
                    return source_data.get("V3Score")

                if source_data.get("V2Score") is not None:
                    return source_data.get("V2Score")

        return None