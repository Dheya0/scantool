# Render background worker: safe separation plan

## Current preview mode

The current free preview intentionally remains a **combined** service. It runs Flask and one RQ worker under a supervisor so the existing deployment remains available without adding a paid Render resource.

This is not full worker isolation: a Render restart or redeploy of that combined service also restarts its worker. The supervisor now supports separate roles, but the live blueprint is not switched to web-only until a dedicated worker has been provisioned and verified.

## Proposed dedicated worker

Render background workers are continuously running services and do not serve inbound HTTP. The worker should use the same repository, Dockerfile, database, Redis instance, queue name, Flask secret and job-encryption key as the web service.

```yaml
services:
  - type: worker
    name: ethical-security-scanner-preview-worker
    runtime: docker
    plan: 1c-2g
    region: frankfurt
    branch: main
    dockerfilePath: ./Dockerfile
    dockerContext: .
    dockerCommand: python preview_supervisor.py
    autoDeployTrigger: off
    maxShutdownDelaySeconds: 300
    envVars:
      - key: FLASK_ENV
        value: production
      - key: SCANNER_ROLE
        value: worker
      - key: FLASK_SECRET_KEY
        sync: false
      - key: SCANNER_JOB_ENCRYPTION_KEY
        sync: false
      - key: DATABASE_URL
        fromDatabase:
          name: ethical-security-scanner-preview-db
          property: connectionString
      - key: REDIS_URL
        fromService:
          name: ethical-security-scanner-preview-queue
          type: keyvalue
          property: connectionString
      - key: SCAN_QUEUE_NAME
        value: scans
      - key: SCAN_JOB_TIMEOUT_SECONDS
        value: "6000"
```

The Standard 1 CPU / 2 GB worker tier is the safer initial choice for a worker that may launch Chromium/Selenium. Verify current pricing and memory headroom in Render before creating it. No worker resource is created by this repository change.

## Cutover sequence

1. Create the worker service and copy the **exact same** `FLASK_SECRET_KEY` and `SCANNER_JOB_ENCRYPTION_KEY` values from the web service. Do not generate different keys for the worker.
2. Confirm its startup logs show the dependency preflight succeeded and RQ is listening on `scans`.
3. Confirm a harmless worker health job succeeds and that the queue reports the worker as available.
4. Only then set `SCANNER_ROLE=web` on the web service. The web service will apply migrations and serve HTTP without starting a queue consumer.
5. Keep worker auto-deploy disabled for UI-only releases. Deploy worker changes deliberately when queue/task execution code changes, and only after accounting for active jobs.

The supervisor has distinct `web`, `worker`, and `combined-preview` roles. The default remains `combined-preview` for backwards compatibility until the cutover is approved.