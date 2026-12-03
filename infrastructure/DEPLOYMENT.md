# Deployment Notes — CIPRI SENTINEL v1.1.0

The root `docker-compose.yml` runs PostgreSQL, the FastAPI service and the built React application served by Nginx. Nginx proxies `/api/` to FastAPI, while Vite provides the equivalent proxy during local development. Compose uses health checks so the database is ready before the API, and the API/database readiness check is successful before the web container starts.

This setup is intended for local development and demonstration, not production deployment. It was statically reviewed but Docker image builds were not executed in the release-preparation environment.

Production hardening required: TLS termination, secrets manager, non-default credentials, restricted network policies, database migrations, backups and recovery drills, observability, rate limits, secure cookie/session policy, dependency and image scanning, retention controls, multi-user authorization and an incident response process.
