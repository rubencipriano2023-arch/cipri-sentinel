# CIPRI SENTINEL: An Explainable Vulnerability Prioritisation Research Platform

**Manuscript status:** independent software description draft; not ready for journal/conference submission. A real-world empirical evaluation and independent review remain outstanding.

## Abstract

Vulnerability-management teams must prioritise large and changing collections of software weaknesses using heterogeneous information. Technical severity, estimated exploitation likelihood, known-exploitation catalogues and asset criticality describe different aspects of the decision and must not be conflated. This paper presents CIPRI SENTINEL, an independent research software prototype designed to register vulnerability findings, enrich them from public intelligence sources, retain provenance records and support explainable prioritisation experiments. The artefact comprises a FastAPI service, a React/TypeScript web interface, relational persistence, CSV ingestion, audit events and an offline machine-learning benchmark. The research pipeline enforces feature-observation timestamps, outcome-window governance and chronological train/validation/test partitions with a 30-day label-horizon purge. Reference rankings and logistic-regression ablations are specified in advance. The current release includes a synthetic fixture solely for software verification; it contains no curated empirical cohort and therefore reports no model-performance findings. The contribution at this stage is an executable and auditable software artefact and a documented evaluation protocol. Empirical claims are deferred until sourced data, independent outcome adjudication and held-out evaluation are complete.

**Keywords:** vulnerability management; prioritisation; EPSS; CVSS; CISA KEV; software engineering; temporal evaluation; research software.

## 1. Introduction

Public vulnerability feeds expose practitioners to a continuous stream of CVE records, severity assessments and threat-intelligence signals. CVSS communicates technical severity, whereas EPSS estimates the probability of observed exploitation activity during a future 30-day period. CISA's Known Exploited Vulnerabilities catalogue records vulnerabilities for which exploitation is known to CISA. These data sources answer different questions; none by itself represents the full risk to a specific asset. Asset criticality and local operational context are also necessary for remediation decisions.

CIPRI SENTINEL explores how a software artefact can combine these signals while preserving their temporal and source context. The project is deliberately framed as decision support rather than an autonomous security authority.

## 2. Research objectives

The artefact is designed to: (i) register CVE observations against assets; (ii) retrieve read-only enrichment from public sources; (iii) retain source responses and retrieval metadata; (iv) explain a transparent baseline risk score; (v) expose an auditable workflow; and (vi) provide a separate experimental pipeline for comparison of reference rankings and supervised models. The quantitative research hypotheses remain untested until a sourced and adjudicated dataset is available.

## 3. Software design and implementation

The application uses a modular architecture. The FastAPI backend exposes authenticated REST endpoints and persists vulnerabilities, users, audit records and enrichment snapshots through SQLAlchemy. SQLite supports local development, while Docker Compose provides a PostgreSQL deployment path. The React/TypeScript frontend offers overview, vulnerability, intelligence, research and audit workspaces. Public NVD, FIRST EPSS and CISA KEV lookups are read-only. CSV ingestion is size-bounded and validates CVE identifiers and numerical ranges.

The online weighted score is a transparent heuristic used for triage. It is not the offline logistic-regression model, and it must not be described as a calibrated probability of compromise. The prototype does not perform active scanning, exploitation or automated remediation.

## 4. Research data and temporal evaluation

The machine-learning pipeline is intentionally separate from the operational application. It expects point-in-time observations for CVSS, EPSS, CISA KEV membership and asset criticality. Each feature must have a source-observation timestamp no later than the prediction timestamp. EPSS model generation and CVSS version are preserved. Positive outcomes require dated, independently sourced evidence within the specified 30-day window; negative outcomes require documented observation coverage through the end of that horizon. Unknown or censored observations must not be treated as negatives.

The benchmark specifies chronological date partitions, a 30-day label-window purge, training-only preprocessing, validation-only threshold selection and date-cluster bootstrap uncertainty intervals. It compares CVSS, EPSS, KEV-first and weighted-rule rankings with logistic regression and feature ablations. The evaluator reports average precision, precision@k, recall@k, calibration and related metrics. These design choices reduce selected leakage risks but cannot establish source completeness, representativeness or label truth.

The synthetic data generator creates fabricated data solely to exercise parsing, audits, splitting and metric generation. It is not used as scientific evidence.

## 5. Reproducibility and provenance

The repository includes collectors for historical EPSS snapshots, current CISA KEV snapshots and NVD change-history events; a dataset dictionary; structural/time-alignment auditing; SHA-256 provenance manifests; a deterministic release packager; Python tests; and a CI workflow. Raw public-source payloads are preserved separately from derived features. Data-source terms and attribution requirements are documented in `research/SOURCE_CATALOG.md`.

## 6. Verification status

The preparation environment executed 50 Python tests successfully and completed Python byte-compilation and shell-syntax checks. The frontend production build could not be completed because npm dependency installation timed out in the preparation environment. Docker image construction was not run because Docker was unavailable. No empirical model comparison using a curated real-world dataset has been performed. These verification limits are part of the release record and should not be hidden.

## 7. Limitations and threats to validity

The prototype lacks complete role-based access control, multi-tenant isolation, login rate limiting, database migrations, tamper-evident audit storage and production-grade secrets/session management. Its frontend stores bearer tokens in local storage, and the application is not suitable for exposure to the public Internet without further hardening.

The proposed empirical study is vulnerable to delayed and incomplete public reporting, source-selection bias, changing EPSS model generations, incomplete historical snapshots, CVSS revisions, uncertain negative-label coverage and context-specific asset criticality. A current CISA KEV snapshot cannot be retroactively treated as the historical membership state. KEV `dateAdded` is a catalogue date, not necessarily the actual date of first exploitation. The outcome definition must remain independent and explicit.

## 8. Conclusion and future work

CIPRI SENTINEL provides an executable software foundation for vulnerability registration, source enrichment, provenance retention and temporally disciplined prioritisation experiments. At the current release, its contribution is the artefact and protocol rather than an empirical claim about model superiority. Future work must complete the structured literature review, create and adjudicate a real point-in-time cohort, freeze the protocol, run the held-out experiments, conduct robustness analyses and obtain independent technical and scientific review.

## References

1. Jacobs, J., Romanosky, S., Edwards, B., Adjerid, I., & Roytman, M. (2021). Exploit Prediction Scoring System (EPSS). *Digital Threats: Research and Practice, 2*(3), Article 20. https://doi.org/10.1145/3436242
2. Peffers, K., Tuunanen, T., Rothenberger, M. A., & Chatterjee, S. (2007). A Design Science Research Methodology for Information Systems Research. *Journal of Management Information Systems, 24*(3), 45–77. https://doi.org/10.2753/MIS0742-1222240302
3. FIRST. (n.d.). *CVSS v4.0 Specification*. https://www.first.org/cvss/v4.0/specification-document
4. FIRST. (n.d.). *Exploit Prediction Scoring System*. https://www.first.org/epss/
5. NIST. (n.d.). *NVD Vulnerability APIs*. https://nvd.nist.gov/developers/vulnerabilities
6. CISA. (n.d.). *Known Exploited Vulnerabilities Catalog*. https://www.cisa.gov/known-exploited-vulnerabilities-catalog
