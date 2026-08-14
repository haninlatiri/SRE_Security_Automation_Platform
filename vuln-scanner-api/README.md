# vuln-scanner-api

This service will centralize vulnerability scanning, result normalization, CVSS enrichment, risk scoring, reporting, and quality gate decisions.

Main responsibilities:

- Receive scan requests from GitLab CI/CD or n8n
- Detect project technologies
- Run security tools such as pip-audit, npm audit, yarn audit, and Trivy
- Normalize scan results into a common JSON format
- Calculate a contextual Risk Score
- Generate security reports
- Return a decision to the Security Quality Gate