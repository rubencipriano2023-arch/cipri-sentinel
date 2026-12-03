# Experimental implementation notes — CIPRI SENTINEL v1.1.0

## Executable benchmark

`ml-engine/evaluate_prioritization.py` implements the current protocol in `EXPERIMENTAL_PROTOCOL_v1.0.md`.

- Chronological unique-date 60/20/20 partitions.
- 30-day label-window purge between training/validation and validation/test.
- Point-in-time feature timestamp and version checks before modelling.
- Reference rankings: CVSS, EPSS, KEV-first/CVSS and a fixed weighted rule.
- Logistic regression with numeric imputation, missingness indicators and scaling; binary imputation.
- Four single-feature ablations.
- Validation-only threshold selection.
- Average precision, precision@k, recall@k, ROC-AUC, Brier score and calibration curves.
- Prediction-date cluster-bootstrap 95% confidence intervals for average precision.
- SHA-256 dataset identity and software-version metadata in the output report.

## Software verification vs scientific evidence

The included synthetic fixture contains 300 fabricated records. It verifies loading, feature-time validation, 30-day label governance, chronological purging, training, scoring and report generation. Its metrics have no evidential status and must not be quoted as thesis results.

## Current experiment status

No sourced, independently adjudicated research cohort has been evaluated in this release. Hypotheses H1 and H2 therefore remain untested. The next research action is dataset construction and source/label adjudication, not model tuning.

## Interpretation constraints

A statistically higher average precision in one test set does not automatically imply a practically meaningful benefit. Report confidence intervals, class counts, missingness, purge counts, source coverage and protocol deviations. Do not select or tune models based on repeated inspection of the test partition.
