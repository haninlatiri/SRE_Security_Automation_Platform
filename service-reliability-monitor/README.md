# service-reliability-monitor

This service will monitor the operational reliability of critical services.

Main responsibilities:

- Check service availability
- Measure latency
- Detect HTTP errors
- Monitor CPU, RAM, and disk usage
- Check Docker container status
- Classify service state as UP, WARNING, DEGRADED, DOWN, or RECOVERED
- Store important events in MongoDB
- Trigger alerts through n8n or Better Stack