# Software Requirements Specification — CIPRI SENTINEL

**Version:** 1.1.0  
**Status:** Independent research software prototype

## 1. Purpose

CIPRI SENTINEL is a web-based vulnerability-management and research platform. Its purpose is to record vulnerability findings, enrich them with selected public intelligence sources, calculate a transparent heuristic priority score, preserve enrichment history and provide a separate offline pipeline for research into vulnerability prioritisation.

The platform is decision support. It is not a vulnerability scanner, exploit framework, remediation engine or production SOC replacement.

## 2. Stakeholders and users

- **Researcher/administrator:** maintains the dataset, uses enrichment, reviews audit history and operates the research pipeline.
- **Security analyst:** registers findings, reviews prioritisation rationale and tracks statuses.
- **Research reviewer:** inspects source provenance, protocol, data dictionary and experimental artefacts.

The current release has a single local administrator account. It does not provide complete role-based multi-user access.

## 3. Functional requirements

| ID | Requirement | Acceptance evidence | Current status |
|---|---|---|---|
| FR-01 | The system shall authenticate users with bearer tokens. | API tests for login and protected routes. | Implemented |
| FR-02 | The system shall store CVE findings and associated asset metadata. | Create/list endpoint tests. | Implemented |
| FR-03 | The system shall prevent duplicate CVE/asset records. | Unique constraint and duplicate tests. | Implemented |
| FR-04 | The system shall calculate a transparent weighted heuristic score. | Scoring unit tests. | Implemented |
| FR-05 | The system shall distinguish unknown intelligence from low priority. | Missing-data scoring tests. | Implemented |
| FR-06 | The system shall import bounded CSV files and report created/skipped rows. | CSV validation and size-limit tests. | Implemented |
| FR-07 | The platform shall retrieve current public EPSS, NVD and KEV data on demand. | Connector tests plus controlled live-source verification. | Implemented; live network verification not run in this development session |
| FR-08 | The platform shall persist every enrichment response as an immutable snapshot. | Enrichment-history integration test. | Implemented |
| FR-09 | The platform shall expose a history endpoint for prior enrichment snapshots. | Authenticated API integration test. | Implemented |
| FR-10 | The platform shall record audit events for important user actions. | Audit table review and endpoint tests. | Implemented |
| FR-11 | The research pipeline shall compare CVSS, EPSS, KEV, weighted and logistic-regression approaches. | Chronological ML benchmark run. | Implemented |
| FR-12 | The research pipeline shall run feature-ablation experiments. | Ablation metrics in `metrics.json`. | Implemented |
| FR-13 | The research pipeline shall use chronological train/validation/test partitions. | Test verifies non-overlapping date periods. | Implemented |
| FR-14 | The research pipeline shall record dataset hash, source description, EPSS version distribution, software versions and split periods. | Report metadata inspection. | Implemented |

## 4. Non-functional requirements

- **NFR-01 Security:** passwords are stored as PBKDF2-HMAC-SHA256 hashes; API endpoints other than health and login require authentication.
- **NFR-02 Secret management:** the API refuses to start with placeholder JWT/admin secrets; secrets must be changed before first startup.
- **NFR-03 Data provenance:** enrichment results are stored as dated snapshots; external data is not silently treated as timeless truth.
- **NFR-04 Reproducibility:** experiments record the dataset SHA-256, source description, seed, split dates and package versions.
- **NFR-05 Temporal validity:** all model features must have been observable on or before `prediction_date`; targets refer to a bounded future window.
- **NFR-06 Maintainability:** API, persistence, scoring, integrations and model evaluation are kept in separate modules.
- **NFR-07 Portability:** local development uses Python and SQLite; Docker Compose uses PostgreSQL. The frontend targets modern browsers.
- **NFR-08 Fail-safe interpretation:** missing threat-intelligence indicators must not be presented as confirmed low risk.
- **NFR-09 Performance:** measure API response time, source-enrichment latency and model inference time before making performance claims.
- **NFR-10 Accessibility:** keyboard navigation, contrast and screen-reader labels remain validation work.

## 5. Data and validation constraints

- CVE identifiers follow the `CVE-YYYY-NNNN...` format.
- CVSS is constrained to 0–10; EPSS to 0–1; asset criticality to 1–5.
- The current operational register stores one finding per CVE/asset pair.
- Research rows must include a prediction timestamp and historically aligned values.
- A negative exploitation label requires adequate observation coverage. Missing evidence is not automatically a negative event.

## 6. Acceptance and release gates

A release may be called *locally functionally validated* when backend tests pass, ML pipeline tests pass, the API startup/login smoke test passes and the expected artifacts are generated. A release must not be called production-ready until security review, database migrations, access-control design, backups, operational monitoring, dependency scanning and frontend build/deployment validation are complete.
