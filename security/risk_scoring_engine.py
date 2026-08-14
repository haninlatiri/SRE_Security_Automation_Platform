import json
from datetime import datetime, timezone
from pathlib import Path


REPORT_DIR = Path("reports")
CONTEXT_PATH = Path("security/service_context.json")

PIP_AUDIT_REPORT = REPORT_DIR / "pip-audit-report.json"
NPM_AUDIT_REPORT = REPORT_DIR / "npm-audit-report.json"
TRIVY_REPORT = REPORT_DIR / "trivy-fs-report.json"
OUTPUT_REPORT = REPORT_DIR / "security-risk-report.json"


SEVERITY_SCORE = {
    "CRITICAL": 30,
    "HIGH": 24,
    "MEDIUM": 12,
    "MODERATE": 12,
    "LOW": 5,
    "UNKNOWN": 3
}

EXPLOITABILITY_SCORE = {
    "active_exploitation_known": 15,
    "public_exploit_available": 12,
    "probable": 7,
    "low": 2,
    "unknown": 0
}

ENVIRONMENT_SCORE = {
    "production": 10,
    "staging": 5,
    "preproduction": 5,
    "development": 2,
    "local": 0,
    "test": 0
}

EXPOSURE_SCORE = {
    "public": 15,
    "internet": 15,
    "internal": 8,
    "private": 0,
    "not_exposed": 0
}

SERVICE_CRITICALITY_SCORE = {
    "critical": 10,
    "high": 8,
    "medium": 5,
    "low": 2
}

DEPENDENCY_TYPE_SCORE = {
    "direct_runtime": 8,
    "transitive_runtime": 4,
    "dev_dependency": 1,
    "unknown": 3
}

PACKAGE_STATUS_SCORE = {
    "new_package": 7,
    "updated_package": 6,
    "existing_package_new_cve": 6,
    "existing_package": 3,
    "patched_package": 0,
    "removed_package": 0,
    "unknown": 3
}


def load_json(path: Path, default):
    if not path.exists():
        return default

    try:
        with path.open("r", encoding="utf-8") as file:
            return json.load(file)
    except json.JSONDecodeError:
        return default


def normalize_severity(value):
    if not value:
        return "UNKNOWN"

    severity = str(value).upper()

    if severity == "MODERATE":
        return "MEDIUM"

    if severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        return severity

    return "UNKNOWN"


def to_float(value):
    try:
        if value is None:
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def extract_trivy_cvss(vulnerability):
    cvss_data = vulnerability.get("CVSS", {})
    scores = []

    if isinstance(cvss_data, dict):
        for provider_data in cvss_data.values():
            if isinstance(provider_data, dict):
                for key in ["V3Score", "V2Score", "Score"]:
                    score = to_float(provider_data.get(key))
                    if score is not None:
                        scores.append(score)

    return max(scores) if scores else None


def extract_npm_cvss(via_item, vulnerability_data):
    if isinstance(via_item, dict):
        cvss = via_item.get("cvss", {})
        if isinstance(cvss, dict):
            score = to_float(cvss.get("score"))
            if score is not None:
                return score

    cvss = vulnerability_data.get("cvss", {})
    if isinstance(cvss, dict):
        score = to_float(cvss.get("score"))
        if score is not None:
            return score

    return None


def parse_pip_audit_report():
    data = load_json(PIP_AUDIT_REPORT, {"dependencies": []})
    vulnerabilities = []

    for dependency in data.get("dependencies", []):
        package_name = dependency.get("name", "unknown")
        package_version = dependency.get("version", "unknown")

        for vuln in dependency.get("vulns", []):
            fix_versions = vuln.get("fix_versions", [])

            vulnerabilities.append({
                "source": "pip-audit",
                "type": "dependency_vulnerability",
                "package": package_name,
                "current_version": package_version,
                "vulnerability_id": vuln.get("id", "UNKNOWN"),
                "severity": normalize_severity(vuln.get("severity")),
                "cvss": to_float(vuln.get("cvss")),
                "fix_available": bool(fix_versions),
                "fixed_version": ", ".join(fix_versions) if fix_versions else None
            })

    return vulnerabilities


def parse_npm_audit_report():
    data = load_json(NPM_AUDIT_REPORT, {"vulnerabilities": {}})
    vulnerabilities = []

    npm_vulnerabilities = data.get("vulnerabilities", {})

    if not isinstance(npm_vulnerabilities, dict):
        return vulnerabilities

    for package_name, vulnerability_data in npm_vulnerabilities.items():
        severity = normalize_severity(vulnerability_data.get("severity"))
        via_items = vulnerability_data.get("via", [])

        if not isinstance(via_items, list):
            via_items = []

        if via_items:
            for via_item in via_items:
                if isinstance(via_item, dict):
                    vulnerabilities.append({
                        "source": "npm-audit",
                        "type": "dependency_vulnerability",
                        "package": package_name,
                        "current_version": vulnerability_data.get("range", "unknown"),
                        "vulnerability_id": str(via_item.get("source", via_item.get("name", "UNKNOWN"))),
                        "severity": normalize_severity(via_item.get("severity", severity)),
                        "cvss": extract_npm_cvss(via_item, vulnerability_data),
                        "fix_available": bool(vulnerability_data.get("fixAvailable")),
                        "fixed_version": None
                    })
        else:
            vulnerabilities.append({
                "source": "npm-audit",
                "type": "dependency_vulnerability",
                "package": package_name,
                "current_version": vulnerability_data.get("range", "unknown"),
                "vulnerability_id": "NPM-ADVISORY",
                "severity": severity,
                "cvss": extract_npm_cvss({}, vulnerability_data),
                "fix_available": bool(vulnerability_data.get("fixAvailable")),
                "fixed_version": None
            })

    return vulnerabilities


def parse_trivy_report():
    data = load_json(TRIVY_REPORT, {"Results": []})
    vulnerabilities = []

    for result in data.get("Results", []):
        target = result.get("Target", "unknown")

        for vuln in result.get("Vulnerabilities", []) or []:
            vulnerabilities.append({
                "source": "trivy",
                "type": "dependency_vulnerability",
                "target": target,
                "package": vuln.get("PkgName", "unknown"),
                "current_version": vuln.get("InstalledVersion", "unknown"),
                "vulnerability_id": vuln.get("VulnerabilityID", "UNKNOWN"),
                "severity": normalize_severity(vuln.get("Severity")),
                "cvss": extract_trivy_cvss(vuln),
                "fix_available": bool(vuln.get("FixedVersion")),
                "fixed_version": vuln.get("FixedVersion")
            })

        for secret in result.get("Secrets", []) or []:
            vulnerabilities.append({
                "source": "trivy",
                "type": "secret",
                "target": target,
                "package": "secret-detection",
                "current_version": None,
                "vulnerability_id": secret.get("RuleID", "SECRET_DETECTED"),
                "severity": normalize_severity(secret.get("Severity", "HIGH")),
                "cvss": None,
                "fix_available": False,
                "fixed_version": None
            })

        for misconfiguration in result.get("Misconfigurations", []) or []:
            vulnerabilities.append({
                "source": "trivy",
                "type": "misconfiguration",
                "target": target,
                "package": misconfiguration.get("Type", "misconfiguration"),
                "current_version": None,
                "vulnerability_id": misconfiguration.get("ID", "MISCONFIGURATION"),
                "severity": normalize_severity(misconfiguration.get("Severity")),
                "cvss": None,
                "fix_available": False,
                "fixed_version": None
            })

    return vulnerabilities


def technical_severity_score(vulnerability):
    cvss = vulnerability.get("cvss")

    if cvss is not None:
        return round(min(cvss * 3, 30), 2), "cvss"

    severity = normalize_severity(vulnerability.get("severity"))
    return SEVERITY_SCORE.get(severity, 3), "severity_fallback"


def calculate_risk_score(vulnerability, context):
    technical_score, scoring_method = technical_severity_score(vulnerability)

    exploitability = EXPLOITABILITY_SCORE.get(
        context.get("default_exploitability", "unknown"),
        0
    )

    environment = ENVIRONMENT_SCORE.get(
        context.get("environment", "development"),
        2
    )

    exposure = EXPOSURE_SCORE.get(
        context.get("exposure", "internal"),
        8
    )

    service_criticality = SERVICE_CRITICALITY_SCORE.get(
        context.get("service_criticality", "medium"),
        5
    )

    dependency_type = DEPENDENCY_TYPE_SCORE.get(
        context.get("default_dependency_type", "unknown"),
        3
    )

    package_status = PACKAGE_STATUS_SCORE.get(
        context.get("default_package_status", "existing_package"),
        3
    )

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
    vulnerability["risk_level"] = risk_level(final_score)

    return vulnerability


def risk_level(score):
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def decide_quality_gate(vulnerabilities):
    if not vulnerabilities:
        return "ALLOW"

    # Hard Blocking Rules
    if any(v.get("type") == "secret" for v in vulnerabilities):
        return "BLOCK"

    if any(v.get("severity") == "CRITICAL" for v in vulnerabilities):
        return "BLOCK"

    max_score = max(v.get("risk_score", 0) for v in vulnerabilities)

    if max_score >= 80:
        return "BLOCK"

    if max_score >= 60:
        return "APPROVAL_REQUIRED"

    if max_score >= 40:
        return "WARN"

    return "ALLOW"


def remove_duplicates(vulnerabilities):
    seen = set()
    unique = []

    for vulnerability in vulnerabilities:
        key = (
            vulnerability.get("source"),
            vulnerability.get("package"),
            vulnerability.get("vulnerability_id"),
            vulnerability.get("target")
        )

        if key not in seen:
            seen.add(key)
            unique.append(vulnerability)

    return unique


def main():
    REPORT_DIR.mkdir(exist_ok=True)

    context = load_json(CONTEXT_PATH, {})
    vulnerabilities = []

    vulnerabilities.extend(parse_pip_audit_report())
    vulnerabilities.extend(parse_npm_audit_report())
    vulnerabilities.extend(parse_trivy_report())

    vulnerabilities = remove_duplicates(vulnerabilities)

    scored_vulnerabilities = [
        calculate_risk_score(vulnerability, context)
        for vulnerability in vulnerabilities
    ]

    max_risk_score = max(
        [v.get("risk_score", 0) for v in scored_vulnerabilities],
        default=0
    )

    severity_counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0
    }

    for vulnerability in scored_vulnerabilities:
        severity = normalize_severity(vulnerability.get("severity"))
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

    decision = decide_quality_gate(scored_vulnerabilities)

    final_report = {
        "project": context.get("project", "devsecops-sre-platform"),
        "service": context.get("service", "security-platform"),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan_status": "completed",
        "total_vulnerabilities": len(scored_vulnerabilities),
        "severity_counts": severity_counts,
        "max_risk_score": max_risk_score,
        "risk_level": risk_level(max_risk_score),
        "recommended_decision": decision,
        "vulnerabilities": scored_vulnerabilities
    }

    with OUTPUT_REPORT.open("w", encoding="utf-8") as file:
        json.dump(final_report, file, indent=2)

    print(f"Risk report generated: {OUTPUT_REPORT}")
    print(f"Decision: {decision}")


if __name__ == "__main__":
    main()