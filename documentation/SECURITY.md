# Security Notes and Deployment Checklist — v1.1.0

CIPRI SENTINEL is a local research prototype. Before exposing it to a network or using real organizational data:

- Replace all sample passwords and secrets. Never commit `.env` files or `.local-admin-credentials.txt`.
- Use HTTPS and a reviewed reverse-proxy configuration.
- Restrict CORS to exact trusted origins when calling the API cross-origin.
- Add account lockout/rate limiting, password reset and token revocation procedures.
- Add role-based authorization and least-privilege database credentials.
- Add schema migrations, tested backups, recovery procedures and retention policies.
- Add audit-log integrity controls; current append-only snapshot behaviour is enforced by application convention only.
- Validate and sanitize imported data; review privacy, data handling and licensing obligations.
- Add request/concurrency limits and abuse monitoring.
- Review dependency vulnerabilities and pin/scan container images.
- Define a data provenance and freshness policy for each external source.
- Never interpret a missing EPSS/NVD/KEV response as proof that a CVE is not vulnerable or exploited.

This checklist is not a security certification or penetration-test report.
