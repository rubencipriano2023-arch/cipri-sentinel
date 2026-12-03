# Threat Model — CIPRI SENTINEL v1.1.0

**Scope:** independent local research prototype. This is a preliminary STRIDE-oriented review, not a penetration-test report, security audit or formal certification.

## Assets to protect

1. User credentials and JWT signing secret.
2. Vulnerability register and asset identifiers/criticality metadata.
3. Enrichment snapshots and audit events.
4. Research datasets, labels, model artifacts and experimental results.
5. Integrity of model evaluation and thesis claims.

## Trust boundaries and data flows

- Browser → Vite/Nginx → FastAPI: authenticated JSON and CSV requests.
- FastAPI → SQL database: user, finding, audit and snapshot persistence.
- FastAPI → NIST/FIRST/CISA: outbound read-only HTTPS requests.
- Research pipeline → local CSV/model/report artifacts: offline feature processing and evaluation.

External descriptions, CVE metadata and CSV cells are untrusted data. They must never be treated as code, shell commands or trusted model labels by default.

## Threats and mitigations

| STRIDE class | Example threat | Current control | Remaining work |
|---|---|---|---|
| Spoofing | Credential guessing or stolen bearer token | Password hashing; expiring JWT; auth required for data routes; expired token clears the client session | Rate limiting, account lockout, revocation/session management |
| Tampering | Unauthorized modification of findings or snapshots | Authenticated write routes; validation; enrichment history appended by API | RBAC, database constraints/permissions, tamper-evident audit chain |
| Repudiation | User denies changing a finding | Audit events for login, creation, status changes, CSV import and enrichment | Request correlation IDs and protected audit retention |
| Information disclosure | Credentials or asset data exposed in logs, browser storage or backups | Do not log passwords/tokens; local-only prototype guidance; `.env` excluded from Git | Replace localStorage token storage for network deployments; encryption/retention review |
| Denial of service | Large CSV or repeated external enrichment exhausts resources | 5 MB CSV limit; outbound request timeout; one-hour KEV cache | Rate limits, row-count cap, concurrency controls and job queue |
| Elevation of privilege | Weak/default startup credentials allow takeover | Startup rejects placeholder/short secrets | RBAC and least-privilege operational/database accounts |

## Research integrity threats

The ML pipeline introduces an additional integrity boundary: a dataset can contain future information, censored or noisy labels, duplicated CVEs or undocumented transformations. Controls include point-in-time feature timestamps, source version metadata, a 30-day label-governance contract, chronological purging, one CVE per row in the current benchmark, dataset hashing and explicit data dictionaries. These controls reduce but do not eliminate confounding, reporting bias, source coverage bias or dataset shift.

## Safe-use boundaries

The system performs no active scanning, exploitation, credential testing or automated remediation. Public-source lookups are read-only. Do not upload confidential production datasets to an unreviewed deployment. Do not treat the heuristic score as probability of compromise or as an autonomous remediation decision.

## Residual risk priorities

1. Add request rate limiting and login abuse controls.
2. Add database migrations and tested backups.
3. Replace browser localStorage bearer-token storage before any network deployment.
4. Introduce roles and tenant/organization isolation before multi-user use.
5. Add dependency/container scanning and a documented patch process.
6. Add signed or append-only audit retention for higher-assurance environments.
