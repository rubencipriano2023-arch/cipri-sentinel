# Dataset readiness checklist — CIPRI SENTINEL v1.1.0

Use this checklist before treating any dataset as suitable for hypothesis testing.

## Cohort and sampling

- [ ] Define target population, sampling period, cohort criteria and exclusions.
- [ ] State the observation unit. Current benchmark accepts one row per CVE only.
- [ ] Record all timestamps in UTC and document timezone conversion.
- [ ] Record source terms/licences and required attribution.

## Features at prediction time

- [ ] Each non-null `cvss_score` has `cvss_observed_at <= prediction_date` and documented `cvss_version_at_prediction`.
- [ ] Each non-null `epss_score` comes from the exact historical EPSS snapshot; `epss_observed_at <= prediction_date`; preserve model generation.
- [ ] `in_kev_at_prediction` comes from a dated KEV snapshot with `kev_snapshot_date <= prediction_date`.
- [ ] `asset_criticality` uses a documented rubric and `asset_assessed_at <= prediction_date`.
- [ ] Missing values mean unavailable/unknown, not zero or “not exploited”.

## Outcome labels

- [ ] Define accepted exploitation evidence and label adjudication rules.
- [ ] For each positive row, record `label_evidence_date` within `(prediction_date, prediction_date + 30 days]`.
- [ ] For every row, identify `label_source`.
- [ ] For each negative row, verify `label_window_end >= prediction_date + 30 days`.
- [ ] Exclude censored or insufficiently observed rows; do not silently label them 0.
- [ ] Keep publication date, event date, retrieval date, adjudication notes and confidence in a separate evidence ledger.
- [ ] Do not use current KEV membership as a proxy for future exploitation.

## Reproducibility and validation

- [ ] Preserve raw files unchanged and calculate SHA-256 digests.
- [ ] Run `python audit_research_dataset.py <dataset.csv>` and archive the JSON report.
- [ ] Review the generated purge counts and confirm 30-day outcome windows do not cross partition boundaries.
- [ ] Freeze the protocol before inspecting the final test partition.
- [ ] Record code version, package versions, seed and experiment parameters.

## Interpretation

A dataset passing the executable audit has passed structural and time-alignment checks only. It has **not** been certified as representative, complete, unbiased, legally reusable or scientifically valid. These aspects require manual review and documented research judgement.
