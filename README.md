# CIPRI SENTINEL

**Version 1.1.0 · Independent cybersecurity research software and thesis project**

CIPRI SENTINEL is an independent thesis-style research and vulnerability-management platform for explainable vulnerability prioritization. It combines a FastAPI backend, a React/TypeScript dashboard, public threat-intelligence enrichment, CSV ingestion, audit events and an offline experimental ML benchmark.

> **Research and safety notice:** this is an independent research prototype and decision-support application. It is not a certified vulnerability scanner, SOC platform, penetration-testing tool or substitute for professional security assessment. The live risk score is a transparent weighted heuristic, not a probability of compromise. A deterministic generator can create synthetic data locally for software verification only; the generated CSV is not committed to this repository. No scientific hypothesis has been supported by the synthetic metrics.

## Independent academic status

This repository presents an independent thesis-style research project. It has no university affiliation, academic supervisor, institutional endorsement or degree-awarding status. The thesis draft and research protocol are openly shared for transparency and reproducibility; empirical conclusions remain pending validation on a real, audited dataset.

## What is delivered

### Application

- FastAPI backend with bearer-token authentication and PBKDF2-HMAC-SHA256 password hashing.
- React 19 + TypeScript dashboard with overview, vulnerability register, intelligence sources, research notes and audit log.
- SQLite local mode and PostgreSQL Docker Compose mode.
- CVE/asset register with duplicate protection, status workflow, CSV import and bounded uploads.
- On-demand read-only enrichment from NIST NVD, FIRST EPSS and CISA KEV.
- Enrichment-history snapshots containing source payloads and available source timestamps.
- Database-aware API health endpoint.
- Same-origin `/api/v1` routing in Vite development and Nginx/Docker deployments.

### Research and data engineering

- Public FIRST EPSS historical snapshot collector and current CISA KEV snapshot collector.
- Optional NVD CVE Change History collection, pagination and raw-source preservation.
- SHA-256 provenance manifests and NVD history CSV export.
- Point-in-time feature timestamp checks for CVSS, EPSS, CISA KEV and asset criticality.
- Outcome-label governance for verified 30-day future exploitation events.
- Chronological 60/20/20 split with a 30-day label-horizon purge between partitions.
- Reference rankings: CVSS, EPSS, KEV-first/CVSS and a fixed weighted rule.
- Logistic regression plus four feature ablations.
- Average precision, precision@k, recall@k, ROC-AUC, Brier score, calibration and date-cluster bootstrap intervals.
- Dataset SHA-256 audit report, software-version metadata and experimental protocol.

## Quick start — macOS / Apple Silicon

Requirements: Python 3.11+, Node.js 20+, npm and an internet connection for dependency installation and public-source enrichment.

From the project root:

```bash
./scripts/bootstrap_macos.sh
```

The helper creates `backend/.venv`, installs Python dependencies, creates `backend/.env` with local-only random secrets if absent, saves the local admin login in `.local-admin-credentials.txt` and installs frontend dependencies. Keep `.local-admin-credentials.txt` private; it is excluded from Git.

Start the API in Terminal 1:

```bash
cd backend
source .venv/bin/activate
uvicorn app.main:app --reload
```

Start the frontend in Terminal 2:

```bash
cd frontend
npm run dev
```

Open <http://localhost:5173>. The API documentation is at <http://localhost:8000/docs>. Vite proxies `/api` requests to the local API, so the browser uses the same origin.

### Manual setup

Backend:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Set a unique `ADMIN_PASSWORD` (14+ characters) and `JWT_SECRET` (32+ random characters) in `backend/.env`. Example secret generation: `openssl rand -hex 32`. Then start Uvicorn as above.

Frontend, in a second terminal:

```bash
cd frontend
npm install
npm run dev
```

## Run with Docker Compose

From the project root:

```bash
cp .env.example .env
```

Set all values. Use URL-safe hexadecimal values for `POSTGRES_PASSWORD` and `JWT_SECRET` (for example `openssl rand -hex 32`); set a unique `ADMIN_PASSWORD` of at least 14 characters. The API rejects placeholder/weak startup secrets.

```bash
docker compose up --build
```

Open <http://localhost:5173>. Nginx serves the frontend and proxies `/api/` to FastAPI. The API documentation is at <http://localhost:8000/docs>. Compose starts PostgreSQL first and waits for database-aware API health before starting the web container.

Docker images were not built in the development environment used to prepare this release; the Dockerfiles and Compose YAML were statically reviewed, but container-runtime verification remains outstanding.

## First functional check

1. Sign in with the generated local admin credentials in `.local-admin-credentials.txt` (or those defined in `.env`).
2. Open **Vulnerabilities** and add a test CVE.
3. Review the weighted baseline score and its rationale.
4. Use **Enrich** to perform read-only NVD, EPSS and CISA KEV lookups (internet required).
5. Import `sample-data/vulnerability_import_template.csv` to test CSV ingestion.
6. Review the **Audit** page and **Research** page.

The sample CSV is demonstrative data only. Do not use it as an experimental dataset.

## Public-source collection

Install ML dependencies:

```bash
cd ml-engine
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Collect a historical EPSS snapshot and a current CISA KEV catalogue:

```bash
python collect_public_snapshots.py --date 2026-12-02
```

Collect a date range (weekly sample shown):

```bash
python collect_public_snapshots.py --start-date 2026-10-01 --end-date 2026-10-31 --step-days 7
```

For NVD history, create a UTF-8 file containing one CVE ID per line, then run:

```bash
python collect_public_snapshots.py --date 2026-12-02 --nvd-cve-file ../research/cohort-cves.txt
python export_nvd_history.py data/raw/nvd-history --output artifacts/nvd_change_history.csv
```

`NVD_API_KEY` is optional. Raw source bytes are preserved and hashed. The current CISA KEV feed is not a complete historical archive; do not backfill today's KEV state into old prediction dates. NVD change events are exported as source strings; historical numeric CVSS scores are not automatically reconstructed. Read `ml-engine/DATA_COLLECTION.md` before building the research cohort.

## ML benchmark — synthetic pipeline verification only

From `ml-engine/` with ML dependencies installed:

```bash
python generate_synthetic_demo.py
python audit_research_dataset.py datasets/synthetic_temporal_demo.csv --output artifacts/demo/dataset_audit.json
python evaluate_prioritization.py datasets/synthetic_temporal_demo.csv \
  --output artifacts/demo \
  --data-classification synthetic \
  --source-description "Fabricated pipeline smoke test only"
```

Running the generator creates 300 fabricated records locally. It verifies parsing, timestamp checks, label governance, temporal purging, training and metric generation. Its metrics are not scientific evidence and must not be used in the thesis.

### Required research dataset fields

The full schema is specified in `ml-engine/DATA_DICTIONARY.md`. The most important timestamp requirements are:

- `cvss_observed_at` and `cvss_version_at_prediction` when `cvss_score` is present.
- `epss_observed_at` and a known `epss_model_version` when `epss_score` is present.
- `kev_snapshot_date` when `in_kev_at_prediction` is present.
- `asset_assessed_at` when `asset_criticality` is present.
- Every feature observation timestamp must be at or before `prediction_date`.
- Negative labels need at least 30 days of documented follow-up; positive labels need a source-backed event date within the 30-day horizon.

The benchmark uses chronological unique-date 60/20/20 windows and purges training/validation rows whose label window extends into the next partition. Every partition must contain both target classes after purging. This reduces specific temporal-leakage risks but does not certify source truth or remove all bias.

## Tests and verification

Python tests and static checks, from the project root:

```bash
pip install -r backend/requirements.txt -r ml-engine/requirements.txt
python -m pytest -q
python -m compileall -q backend ml-engine scripts
bash -n scripts/bootstrap_macos.sh
python scripts/verify_release.py --write  # create the local SHA-256 manifest on first use
python scripts/verify_release.py          # verify it on subsequent runs
```

The release-preparation environment passed 50 Python tests, byte-compilation, shell syntax, JSON/YAML parsing and TypeScript/TSX syntax transpilation. A complete npm install/type-check/Vite production build could not be completed because npm registry access timed out. Docker was not available for a container build test. See `FINAL_DELIVERY.md` and `RELEASE_NOTES_1.1.0.md` for the precise verification record.

## API overview

| Method | Path | Purpose | Auth |
|---|---|---|---|
| GET | `/api/v1/health` | API + database readiness | No |
| POST | `/api/v1/auth/token` | Obtain JWT | No |
| GET | `/api/v1/dashboard/summary` | Dashboard metrics | Yes |
| GET | `/api/v1/vulnerabilities` | List findings | Yes |
| POST | `/api/v1/vulnerabilities` | Create finding | Yes |
| PATCH | `/api/v1/vulnerabilities/{id}` | Update status | Yes |
| POST | `/api/v1/vulnerabilities/import-csv` | Import CSV | Yes |
| POST | `/api/v1/vulnerabilities/{id}/enrich` | Query public NVD/EPSS/KEV sources | Yes |
| GET | `/api/v1/vulnerabilities/{id}/enrichment-history` | Read previous enrichment snapshots | Yes |
| GET | `/api/v1/audit` | Read audit events | Yes |

## Project structure

```text
backend/       FastAPI API, persistence, authentication, scoring, enrichment and tests
frontend/      React + TypeScript dashboard, Vite and Nginx routing
ml-engine/     public data collection, dataset audit, export and ML benchmark
research/      proposal, literature-review protocol, experimental protocol and thesis draft
scripts/       macOS bootstrap, release verification and ZIP packaging
sample-data/   CSV import template
documentation/ architecture, software requirements, security and threat model
infrastructure/ deployment guidance
```

## Explicit scope limits

- There is no sourced and manually adjudicated ML research dataset in this release; H1/H2 remain untested.
- The current web connector retrieves current source data on demand; it does not reconstruct past NVD/KEV states by itself.
- The live weighted risk score is a heuristic and is not the trained logistic-regression model.
- The application does not actively scan, exploit or remediate systems.
- The prototype has a local administrator account, not full role-based access control or multi-tenant isolation.
- Database migrations, production secrets management, rate limiting, secure-cookie sessions, backup/restore validation and full deployment hardening remain future work.
- The React production bundle has not been built in the release-preparation environment due npm registry timeouts. Its source syntax was checked, but a full TypeScript typecheck and Vite build remain to be run on a connected machine.

## Research status

Version 1.1.0 is a functional independent research prototype, not a completed academic dissertation or an awarded academic degree. The next academic deliverable is to assemble and independently verify a point-in-time cohort, freeze the label protocol, run the held-out experiments and write the results/discussion from those actual observations. Do not invent results or claim the hypotheses are supported before that work is complete.


## Publication, citation and licensing

- Open-source software licence: MIT. See [`LICENSE`](LICENSE).
- Citation metadata: [`CITATION.cff`](CITATION.cff). Please update the author/ORCID metadata before a formal academic submission.
- Contribution rules: [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
- Security reporting and supported scope: [`SECURITY.md`](SECURITY.md).
- Public GitHub release steps: [`PUBLICATION_GUIDE_PT.md`](PUBLICATION_GUIDE_PT.md).
- Academic publication status: [`research/PUBLICATION_STATUS.md`](research/PUBLICATION_STATUS.md).
- English software-article pre-results draft: [`research/manuscript/SOFTWARE_ARTICLE_DRAFT_EN.md`](research/manuscript/SOFTWARE_ARTICLE_DRAFT_EN.md).
- BibTeX references: [`research/REFERENCES.bib`](research/REFERENCES.bib).
- Source and attribution register: [`research/SOURCE_CATALOG.md`](research/SOURCE_CATALOG.md).

The MIT licence applies to this project's original source code and documentation. Third-party standards, catalogues, scores, names and datasets remain subject to their own terms and attribution requirements. In particular, FIRST requests attribution when EPSS data is used, CVSS use requires attribution under FIRST's specification, and the CISA KEV data mirror documents CC0 terms for the catalogue data. See the source catalogue before redistributing derived datasets.

## Release scope

The source project is prepared for the GitHub repository at https://github.com/rubencipriano2023-arch/cipri-sentinel. The repository visibility is currently private and must be changed by the owner in GitHub Settings before the project is publicly discoverable. The software release is distinct from a peer-reviewed scientific publication; the current research manuscript remains a pre-results draft.


