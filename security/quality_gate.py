import json
import sys
from pathlib import Path


REPORT_PATH = Path("reports/security-risk-report.json")


def load_report():
    if not REPORT_PATH.exists():
        print("Security risk report not found.")
        sys.exit(1)

    with REPORT_PATH.open("r", encoding="utf-8") as file:
        return json.load(file)


def main():
    report = load_report()

    decision = report.get("recommended_decision", "ALLOW")
    max_risk_score = report.get("max_risk_score", 0)
    risk_level = report.get("risk_level", "LOW")
    total_vulnerabilities = report.get("total_vulnerabilities", 0)
    severity_counts = report.get("severity_counts", {})

    print("Security Quality Gate result")
    print("--------------------------------")
    print(f"Total vulnerabilities: {total_vulnerabilities}")
    print(f"Severity counts: {severity_counts}")
    print(f"Max risk score: {max_risk_score}")
    print(f"Risk level: {risk_level}")
    print(f"Decision: {decision}")

    if decision == "BLOCK":
        print("Security Quality Gate failed: pipeline blocked.")
        sys.exit(1)

    if decision == "APPROVAL_REQUIRED":
        print("Security Quality Gate requires manual approval.")
        sys.exit(0)

    if decision == "WARN":
        print("Security Quality Gate warning: pipeline continues.")
        sys.exit(0)

    print("Security Quality Gate passed.")
    sys.exit(0)


if __name__ == "__main__":
    main()