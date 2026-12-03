# CIPRI SENTINEL 1.1.0 — Independent research release

**Release date:** 3 December 2026  
**Project type:** independent cybersecurity research and software-engineering project  
**Author:** Rúben Cipriano

CIPRI SENTINEL is an independent thesis-style research project focused on explainable vulnerability prioritisation. It includes a FastAPI backend, a React/TypeScript interface, database persistence, public-source enrichment, dataset auditing, temporal ML evaluation tools, automated tests and research documentation.

This repository is not affiliated with, submitted to, supervised by, endorsed by or approved by any university or academic institution. It does not claim an awarded academic degree.

## Technical verification

- 50 Python tests passed in the release-preparation environment.
- Python byte-compilation and shell syntax checks passed.
- SHA-256 release manifest verification and ZIP packaging were checked on the prepared local source release.
- Frontend production build was not verified because npm dependency installation timed out.
- Docker image/integration build was not verified because Docker was unavailable.

## Scientific status

The repository contains a research proposal, experimental protocol, source catalogue, bibliography, thesis draft and reproducible analysis tools. It does not contain a validated real-world research cohort or final empirical findings. Synthetic data is generated locally for pipeline verification only. The hypotheses remain untested until a real, sourced, audited and temporally valid cohort is prepared and the pre-specified experiments are executed.

## Safety and scope

The application is a research prototype and decision-support tool. It is not a certified vulnerability scanner, active exploitation tool, remediation system or production-hardened SOC platform. The live risk score is a transparent heuristic, not a probability of compromise.
