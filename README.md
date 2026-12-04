# SRE Security Automation Platform

A containerized DevSecOps platform for vulnerability scanning, contextual risk assessment and asynchronous security workflows.

The project combines a **FastAPI API**, a **MongoDB-backed scan worker**, **GitLab CI/CD security checks**, and integration points for **n8n and Prometheus**.

## Project Goals

- Automate recurring security scans.
- Normalize findings from multiple scanning tools.
- Prioritize vulnerabilities using service context.
- Compare scan results over time.
- Generate structured reports for notifications and investigation.
- Introduce security quality gates into CI/CD workflows.

## Technology Stack

| Area | Technologies |
|------|--------------|
| Backend | Python, FastAPI, Uvicorn |
| Database and Job Storage | MongoDB, PyMongo |
| Containerization | Docker, Docker Compose |
| Security Scanning | pip-audit, npm audit, Trivy |
| CI/CD | GitLab CI/CD |
| Workflow Automation | n8n |
| Metrics | prometheus-client, Prometheus configuration |

## Architecture

```text
Manual Request / Scheduled Workflow
                 |
                 v
          FastAPI Scan API
                 |
          Queue a scan job
                 |
                 v
              MongoDB
                 |
                 v
       Vulnerability Scan Worker
                 |
       +---------+----------+
       |         |          |
   pip-audit  npm audit   Trivy
       |         |          |
       +---------+----------+
                 |
        Normalize and Score
                 |
       Compare with Previous Scan
                 |
       Store Results and Events
                 |
       Generate Structured Reports
                 |
       Notification Integration
```

The API queues scan requests and returns immediately. A separate worker executes the scans and updates job status in MongoDB.

CI/CD scanning uses a separate report-processing workflow defined in `.gitlab-ci.yml`.

## Main Features

### Asynchronous Scan Execution

- Queue scans through an HTTP endpoint.
- Process jobs using a dedicated worker.
- Track pending, running, completed and failed jobs.
- Maintain worker and job heartbeats.
- Retry failed jobs and recover stale executions.

### Multi-Tool Security Scanning

- **pip-audit:** Python dependency vulnerabilities.
- **npm audit:** Node.js dependency vulnerabilities.
- **Trivy filesystem scanning:** vulnerabilities, secrets and misconfigurations.

Scan coverage depends on the project contents, available tools and successful scanner execution.

### Contextual Risk Assessment

Findings are assessed using technical severity and contextual information.

The CI scoring engine considers:

- CVSS or severity fallback.
- Environment and exposure.
- Service criticality.
- Exploitability assumptions.
- Dependency type and package status.
- Availability of a fix.

Scores are project-defined prioritization rules, not a standardized risk methodology.

### Historical Scan Comparison

The daily comparison engine identifies:

- Newly observed findings.
- Findings still present.
- Findings no longer observed.
- Version changes among packages represented in findings.

A finding that disappears is labeled as patched by the current implementation. This does not independently prove remediation.

### Reporting

Structured JSON reports include:

- Finding counts and severity summaries.
- Risk scores and recommended actions.
- New and existing findings.
- Differences from previous scans.
- Storage references and timestamps.

### Metrics and Workflow Integration

- FastAPI exposes a Prometheus-compatible metrics endpoint.
- A Prometheus scrape configuration is included.
- n8n is available through Docker Compose.
- A Markdown document describes the intended daily scan workflow.

## Repository Structure

```text
.
├── .gitignore
├── .gitlab-ci.yml
├── docker-compose.yml
├── README.md
│
├── n8n-workflows/
│   └── daily-scan-workflow.md
│
├── prometheus/
│   └── prometheus.yml
│
├── reports/
│   └── .gitkeep
│
├── security/
│   ├── quality_gate.py
│   ├── risk_scoring_engine.py
│   └── service_context.json
│
├── service-reliability-monitor/
│   └── README.md
│
└── vuln-scanner-api/
    ├── Dockerfile
    ├── README.md
    ├── requirements.txt
    │
    └── app/
        ├── __init__.py
        ├── main.py
        ├── worker.py
        │
        ├── config/
        │   └── projects.json
        │
        ├── database/
        │   └── mongo_client.py
        │
        ├── engine/
        │   ├── daily_diff_engine.py
        │   ├── daily_scan_service.py
        │   └── report_generator.py
        │
        ├── normalizers/
        │   ├── __init__.py
        │   └── vulnerability_normalizer.py
        │
        └── scanners/
            ├── __init__.py
            ├── node_dependency_scanner.py
            ├── python_dependency_scanner.py
            ├── scanner_utils.py
            └── trivy_scanner.py
```

Generated files in the root `reports/` directory are excluded from Git, except `.gitkeep`. Local examples may include `security-risk-report.json`, `build_route.env` and `cto_decision.env`.

## File Guide

| File or Directory | Purpose |
|-------------------|---------|
| `.gitignore` | Excludes virtual environments, dependencies, environment files and generated root reports |
| `.gitlab-ci.yml` | Defines validation, scanning, risk scoring and quality-gate jobs |
| `docker-compose.yml` | Runs MongoDB, the API, the worker and n8n |
| `security/service_context.json` | Configures context for CI risk scoring |
| `security/risk_scoring_engine.py` | Parses CI scanner reports and generates a consolidated risk report |
| `security/quality_gate.py` | Evaluates the report and returns a pipeline exit status |
| `app/main.py` | Defines the HTTP API and metrics mount |
| `app/worker.py` | Claims jobs, runs scans, maintains heartbeats and handles retries |
| `app/config/projects.json` | Lists projects and paths available to the daily scanner |
| `app/database/mongo_client.py` | Manages MongoDB connections and persistence |
| `app/engine/daily_scan_service.py` | Coordinates scanning, scoring, comparison and reporting |
| `app/engine/daily_diff_engine.py` | Compares current findings with historical results |
| `app/engine/report_generator.py` | Creates per-project JSON reports |
| `app/normalizers/vulnerability_normalizer.py` | Normalizes scanner findings |
| `app/scanners/` | Contains scanner integrations and execution utilities |
| `prometheus/prometheus.yml` | Defines monitoring scrape targets |
| `n8n-workflows/daily-scan-workflow.md` | Describes the intended notification workflow |
| `service-reliability-monitor/README.md` | Documents a planned reliability-monitoring component |

## Getting Started

### Requirements

- Git.
- Docker with Docker Compose.
- Internet access for image builds, package installation and vulnerability database updates.

### 1. Clone the Repository

```bash
git clone https://github.com/haninlatiri/SRE_Security_Automation_Platform.git
cd SRE_Security_Automation_Platform
```

### 2. Review the Configuration

Review:

```text
docker-compose.yml
vuln-scanner-api/app/config/projects.json
security/service_context.json
```

The worker mounts the repository read-only at:

```text
/app/projects/devsecops-sre-platform
```

The configured project path must match a path accessible inside the worker container.

### 3. Build and Start the Services

```bash
docker compose up --build -d
```

### 4. Check Service Status

```bash
docker compose ps
docker compose logs --tail=100 vuln-scanner-api vuln-scanner-worker
```

### Local Endpoints

| Service | Address |
|---------|---------|
| API documentation | http://localhost:8000/docs |
| API health | http://localhost:8000/health |
| API metrics | http://localhost:8000/metrics/ |
| n8n | http://localhost:5678 |

The current Compose file does not start Prometheus or Grafana.

## API Usage

### Check API Health

```bash
curl http://localhost:8000/health
```

This endpoint reports API availability; it is not a full database or worker readiness check.

### Queue a Scan

```bash
curl -X POST http://localhost:8000/daily-scan
```

A successful request returns HTTP `202` with a `scan_id` and `status_url`.

### Retrieve Scan Status

Replace `YOUR_SCAN_ID` with the returned identifier:

```bash
curl http://localhost:8000/daily-scan/status/YOUR_SCAN_ID
```

The response includes the stored job lifecycle and, when available, its result.

### PowerShell Example

```powershell
$scan = Invoke-RestMethod `
    -Method Post `
    -Uri "http://localhost:8000/daily-scan"

Invoke-RestMethod `
    -Uri ("http://localhost:8000" + $scan.status_url)
```

Repeat the status request until processing finishes.

## Project Configuration

Projects are defined in:

```text
vuln-scanner-api/app/config/projects.json
```

Example:

```json
{
  "projects": [
    {
      "project_id": "security-platform",
      "name": "DevSecOps SRE Platform",
      "path": "/app/projects/devsecops-sre-platform",
      "environment": "development",
      "exposure": "internal",
      "service_criticality": "high",
      "technologies": ["python", "node", "docker"],
      "scan_enabled": true
    }
  ]
}
```

Additional projects require accessible paths and corresponding container mounts.

## Runtime Configuration

| Variable | Purpose |
|----------|---------|
| `MONGO_URI` | MongoDB connection string |
| `MONGO_DATABASE` | Database name |
| `DAILY_SCAN_DEMO_MODE` | Selects controlled demo findings or real scanner execution |
| `WORKER_POLL_INTERVAL_SECONDS` | Worker polling interval |
| `WORKER_HEARTBEAT_INTERVAL_SECONDS` | Heartbeat interval |
| `WORKER_STALE_JOB_SECONDS` | Threshold for stale-job recovery |
| `WORKER_MAX_ATTEMPTS` | Worker attempt limit |
| `WORKER_ID` | Worker identifier |

In the supplied Compose configuration, the worker has `DAILY_SCAN_DEMO_MODE=false`. Because the worker executes queued scans, its setting determines the scan mode.

## GitLab CI/CD

The pipeline contains five stages:

```text
validate
   ↓
dependency_scan
   ↓
container_scan
   ↓
risk_scoring
   ↓
quality_gate
```

Despite the stage name `container_scan`, the configured Trivy job runs a filesystem scan rather than an image scan.

### Pipeline Jobs

1. Validate the required project files.
2. Run Python dependency scanning.
3. Run Node.js dependency scanning.
4. Run Trivy filesystem scanning.
5. Consolidate findings and calculate risk.
6. Apply the security quality gate.

### Quality-Gate Decisions

| Decision | Current Behavior |
|----------|------------------|
| `ALLOW` | Pipeline continues |
| `WARN` | Warning is printed; pipeline continues |
| `APPROVAL_REQUIRED` | Message is printed; pipeline continues |
| `BLOCK` | Job exits with a failure status |

`APPROVAL_REQUIRED` does not currently enforce a manual approval step.

The CI engine blocks detected secrets, critical-severity findings or findings with a risk score of at least 80. Other thresholds produce approval recommendations or warnings.

### GitHub Hosting

The repository can be hosted on GitHub, but `.gitlab-ci.yml` runs on GitLab. No GitHub Actions workflow is included in this version.

## n8n Workflow

The intended workflow is:

```text
Schedule or Manual Trigger
          ↓
POST /daily-scan
          ↓
Poll the Returned Status URL
          ↓
Wait for Completion
          ↓
Inspect Result and Risk Summary
          ↓
Send Alert or Technical Notification
```

Since scan execution is asynchronous, notifications must use the completed job result rather than the initial queue response.

The repository contains workflow documentation, not an importable n8n workflow export. Scheduling and notification destinations must be configured separately.

## Monitoring

The Prometheus configuration includes scrape targets for:

- `vuln-scanner-api:8000`
- `service-reliability-monitor:9100`

The API exposes metrics through `prometheus-client`.

The reliability-monitor service is currently represented by a README describing intended functionality. Its implementation and Compose service are not included.

Prometheus and Grafana must be configured separately if required. No Grafana dashboards are included in this snapshot.

## Storage

MongoDB is used for:

- Scan jobs.
- Worker status.
- Historical scan results.
- Scan comparisons.
- Security events.

Per-project JSON reports are written under `app/reports/` inside the executing container. That directory has no dedicated persistent volume in the current Compose configuration.

MongoDB and n8n use named Docker volumes.

## Current Limitations

- This version is a development prototype.
- The API routes do not currently implement authentication or authorization.
- The local Compose configuration exposes MongoDB without configured authentication.
- Concurrent-scan protection depends on an appropriate MongoDB unique index; index setup is not included in the inspected files.
- Scanner failures must be distinguished from successful scans with no findings.
- CI scanner commands use `|| true`, and missing or unreadable reports may be treated as empty by the scoring engine.
- CI dependency jobs check root-level manifests; the API requirements file is nested under `vuln-scanner-api/`.
- Historical package comparisons use packages represented in vulnerability findings, not a complete software inventory.
- Findings no longer observed are not necessarily confirmed fixes.
- Automated scheduling and notification delivery require additional n8n configuration.
- End-to-end behavior should be validated in the intended environment.

## Security Considerations

Before deploying beyond a trusted local environment:

- Add API authentication and authorization.
- Restrict network exposure and configure TLS.
- Enable database authentication and least-privilege access.
- Keep credentials outside version control.
- Protect scan reports, which may contain sensitive paths or secret findings.
- Configure persistence, backups and retention.
- Verify that failed or incomplete scans cannot produce a misleading passing result.

Only scan projects and environments you are authorized to assess.

## Roadmap

- Add automated tests and reproducible end-to-end validation.
- Enforce manual approval decisions in CI.
- Add GitHub Actions support.
- Improve scanner failure handling and nested-manifest discovery.
- Provide importable n8n workflows.
- Implement the service reliability monitor.
- Add Prometheus deployment and Grafana dashboards.
- Introduce authenticated access and deployment hardening.

## Author

**Hanin Laatiri**  
Cybersecurity Engineering Student — École Polytechnique de Sousse, Tunisia

- [GitHub](https://github.com/haninlatiri)
- [LinkedIn](https://www.linkedin.com/in/hanin-laatiri-2107b3257)
