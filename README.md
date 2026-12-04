DevSecOps SRE Platform
Project Overview
DevSecOps SRE Platform is a Dockerized platform developed to automate vulnerability detection, risk evaluation, CI/CD security control, service reliability monitoring and incident tracking.
The platform combines DevSecOps and SRE practices to detect security issues early, monitor services continuously and centralize alerts automatically in GitLab Issues.
What the Platform Does
The platform provides:

vulnerability scanning for Python and Node.js dependencies
filesystem and container security scanning using Trivy
CVSS enrichment and contextual risk scoring
CI/CD Security Quality Gate
daily vulnerability scan automation
service availability and latency monitoring
Docker container state monitoring
Prometheus metrics exposure
Grafana alerting
automatic GitLab issue creation through n8n

Global Architecture
flowchart TD
    A[GitLab CI/CD Pipeline] --> B[POST /ci-cd/evaluate]
    B --> C[vuln-scanner-api]

    D[n8n Daily Scan Workflow] --> E[POST /daily-scan]
    E --> C

    C --> F[MongoDB]
    C --> G[Prometheus Metrics]

    H[service-reliability-monitor] --> I[Endpoint, Latency and Docker Checks]
    I --> G

    G --> J[Prometheus]
    J --> K[Grafana Alert Rules]
    K --> L[n8n Webhook]
    L --> M[GitLab Issues]
Main Workflows
   Flux    Workflow    Purpose    Flux 1CI/CD Security PipelineEvaluates vulnerabilities during GitLab CI/CD executionFlux 2Daily Vulnerability ScanRuns scheduled scans and detects new vulnerabilitiesFlux 3Service Reliability MonitorMonitors endpoint availability, latency and Docker container state  
Technology Stack
   Component    Technology    APIFastAPIDatabaseMongoDBAutomationn8nCI/CDGitLab CI/CD + GitLab RunnerSecurity Scannerspip-audit, npm audit, TrivyMetricsPrometheusAlertingGrafanaIncident TrackingGitLab IssuesContainerizationDocker Compose  
Project Structure
devsecops-sre-platform/
│
├── .gitlab-ci.yml
├── docker-compose.yml
├── README.md
├── PRESENTATION.md
│
├── vuln-scanner-api/
│   ├── Dockerfile
│   ├── requirements.txt
│   └── app/
│       ├── main.py
│       ├── metrics.py
│       ├── engine/
│       ├── scanners/
│       ├── normalizers/
│       ├── core/
│       ├── database/
│       └── config/
│
├── service-reliability-monitor/
│   ├── Dockerfile
│   ├── requirements.txt
│   └── app/
│       ├── main.py
│       ├── metrics.py
│       ├── engine/
│       ├── alerts/
│       ├── database/
│       └── config/
│
├── prometheus/
│   └── prometheus.yml
│
├── n8n-workflows/
│
└── docs/
Main Components
   Component    Responsibility    vuln-scanner-apiRuns vulnerability scans, risk scoring, quality gate decisions and exposes security metricsservice-reliability-monitorMonitors service availability, latency and Docker containersMongoDBStores scan history, vulnerability results and reliability eventsn8nOrchestrates daily scans and transforms Grafana alerts into GitLab issuesPrometheusCollects security and reliability metricsGrafanaEvaluates metrics and triggers alert rulesGitLab CI/CDExecutes the CI/CD security pipelineGitLab IssuesCentralizes generated security and reliability incidents  
API Endpoints
   Endpoint    Method    Purpose    /healthGETChecks if the API is running/ci-cd/statusGETChecks CI/CD evaluation availability/ci-cd/evaluatePOSTRuns Flux 1 CI/CD security evaluation/daily-scan/statusGETChecks daily scan availability/daily-scanPOSTRuns Flux 2 daily vulnerability scan/metricsGETExposes Prometheus metrics  
Metrics Families
   Metric Prefix    Workflow    Exposed By    ci_cd_*Flux 1vuln-scanner-apidaily_scan_*Flux 2vuln-scanner-apiservice_reliability_*Flux 3service-reliability-monitor  
Alerting Flow
All alerts are centralized in GitLab Issues.
flowchart LR
    A[Prometheus Metrics] --> B[Grafana Alert Rules]
    B --> C[n8n Webhook]
    C --> D[Prepare GitLab Issue]
    D --> E[GitLab API]
    E --> F[GitLab Issue]
How to Run
Start all services:
docker compose up -d --build
Check running containers:
docker compose ps
Check API health:
curl http://localhost:8000/health
Access services:
   Service    URL    vuln-scanner-apihttp://localhost:8000n8nhttp://localhost:5678Prometheushttp://localhost:9090Grafanahttp://localhost:3000  
Validation
The platform is validated through:

running Docker containers
successful API health checks
successful CI/CD security evaluation
successful daily scan execution
Prometheus targets marked as UP
Grafana alert rules configured for the three workflows
n8n workflow execution success
automatic GitLab issue creation

Documentation
Detailed documentation is available in the docs/ directory:
   Document    Description    Flux 1 - CI/CD SecurityExplains the CI/CD security workflowFlux 2 - Daily ScanExplains the scheduled vulnerability scanFlux 3 - Service ReliabilityExplains the reliability monitoring workflowRisk ScoringExplains the scoring model and quality gateMonitoring and AlertingExplains Prometheus, Grafana, n8n and GitLab IssuesValidationLists validation steps and evidence  
Current Status
Implemented features:

Flux 1: CI/CD Security Pipeline
Flux 2: Daily Vulnerability Scan
Flux 3: Service Reliability Monitor
Prometheus metrics for all workflows
Grafana alert rules for all workflows
n8n workflow for GitLab issue creation
GitLab Runner integration
Docker Compose environment

Result
The project provides a complete DevSecOps and SRE workflow:
Detection
→ Risk Evaluation
→ Security Decision
→ Monitoring
→ Alerting
→ Incident Tracking
