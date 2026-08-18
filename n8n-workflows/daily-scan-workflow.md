# Daily Vulnerability Scan Workflow

## Objective

This workflow automates the daily vulnerability scan process using n8n and vuln-scanner-api.

The goal is to trigger a daily scan, receive the scan result, check if a critical alert or a technical notification is required, and execute the appropriate action.

## Global Workflow

```text
Schedule Trigger / Manual Trigger
        ↓
HTTP Request: POST /daily-scan
        ↓
Check API Status
        ↓
Check Critical Alert
        ↓
Check Notification Required
        ↓
Critical Alert / Technical Notification / No Action