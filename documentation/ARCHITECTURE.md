# Architecture Overview — CIPRI SENTINEL v1.1.0

## Architectural style

The application uses a modular monolith. This keeps local operation and testing manageable for an independent research project while separating API orchestration, domain persistence, scoring, external intelligence and offline research workflows. Service extraction is not justified until measured operational needs demonstrate a reason to distribute the system.

## Runtime components

- **React 19 / TypeScript UI:** overview dashboard, vulnerability register, CSV import, public-intelligence workspace, research notes and audit log.
- **Vite development server:** serves the UI and proxies `/api` requests to FastAPI during local development.
- **Nginx web container:** serves the compiled UI and proxies `/api/` to the FastAPI container in Compose mode.
- **FastAPI application:** authentication, request validation, business orchestration and OpenAPI documentation.
- **SQLAlchemy persistence:** users, vulnerability records, audit events and enrichment snapshots. SQLite is the local default; PostgreSQL is used by Compose.
- **Scoring service:** deterministic weighted baseline and human-readable rationale.
- **Intelligence adapter:** on-demand read-only lookups against NVD, FIRST EPSS and CISA KEV.
- **Offline research pipeline:** public snapshot collection, NVD change-history export, dataset audit, chronological ML benchmark and local model/report artifacts. It does not influence the live application score.

## Main data flow

1. A user authenticates and receives a signed bearer token.
2. The browser sends the token with API requests through same-origin `/api/v1` routing.
3. FastAPI validates the payload and persists the normalized record.
4. User-triggered enrichment makes bounded read-only HTTPS requests to public intelligence services.
5. Enrichment payloads and available source timestamps are stored as historical snapshots.
6. The offline research tools collect raw public snapshots, hash them and create auditable derived artefacts.
7. The ML benchmark validates time-aligned features and outcome labels before applying temporal partitions and fitting the comparison models.

## Baseline scoring model

Let:
- `C = CVSS / 10`,
- `E = EPSS` in `[0,1]`,
- `K = 1` when the record is confirmed in CISA KEV, otherwise `0`,
- `A = (asset_criticality - 1) / 4`.

`RiskScore = 100 × (0.35C + 0.25E + 0.25K + 0.15A)`

Bands: critical ≥80; high ≥60; medium ≥35; low <35. If all vulnerability-intelligence indicators (CVSS, EPSS, KEV) are unavailable, the UI records `unknown`, not `low`.

The formula and weights are initial design choices, not empirically validated parameters. Missing CVSS/EPSS values contribute zero when another intelligence indicator is available; this is a known limitation and can bias the score downward. The UI explicitly describes the result as a heuristic, not a probability of compromise. Sensitivity analysis is still required before research conclusions can be drawn.

## Security boundaries

- The browser stores bearer tokens in local storage in this research prototype. It is not the recommended pattern for network-exposed production deployments.
- Backend settings reject placeholder/short JWT secrets and admin passwords during application startup.
- CSV uploads are limited to 5 MB and each row is validated before insertion.
- External metadata remains untrusted source data; it is never evaluated as executable content.
- Enrichment uses bounded HTTP timeouts and a one-hour in-process cache for the CISA KEV catalogue.
- The health endpoint performs a database readiness query; Compose uses it before starting the web container.

## Research pipeline design

The current benchmark accepts one row per CVE. Every non-null feature requires an observation timestamp at or before `prediction_date`; CVSS requires a version and EPSS requires a known model generation. Positive labels require independently sourced evidence inside the 30-day outcome horizon. Negative labels require documented source coverage through the full 30 days.

The benchmark first defines chronological unique-date 60/20/20 partitions, then purges training and validation rows whose label windows cross the start of the next partition. Models are trained on the training partition, thresholds are selected on validation and final metrics are calculated on the held-out test partition. Average-precision uncertainty uses date-cluster bootstrap resampling. See `research/EXPERIMENTAL_PROTOCOL_v1.0.md`.

## Key architecture decisions

- **ADR-001: Modular monolith first.** Appropriate for a single-developer research prototype; complexity remains low and boundaries are explicit.
- **ADR-002: Explainable baseline before ML.** Establishes a transparent comparator and avoids claiming ML benefits before experiments.
- **ADR-003: On-demand enrichment.** Keeps external lookups user initiated and avoids hidden background traffic.
- **ADR-004: SQLite locally, PostgreSQL in Compose.** Low-friction development with a relational database option for demonstrations.
- **ADR-005: Same-origin API routing.** Vite and Nginx proxy `/api` so the browser does not need environment-specific hostnames or permissive CORS in local/container demos.
- **ADR-006: Purged temporal evaluation.** Outcome windows must mature before the next partition to reduce leakage across model-training and model-selection boundaries.

## Known architectural limitations

Role-based access control, multi-tenant isolation, database migrations, scheduled collection, durable background jobs, database backup/restore drills, rate limiting, secure-cookie sessions and tamper-evident audit storage are not implemented. The current snapshot history is append-only by application convention but not protected by database-level immutability controls. Do not expose this build as a production service without the hardening listed in `SECURITY.md`.
