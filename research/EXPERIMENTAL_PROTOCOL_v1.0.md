# Experimental Protocol v1.0 — CIPRI SENTINEL

**Status:** executable research protocol. Before hypothesis testing on sourced data, freeze and timestamp the cohort, label rules, exclusions and analysis configuration. Any subsequent change must be logged as a protocol deviation.

## Research question

To what extent does combining vulnerability indicators, exploitation probability and asset context improve prioritization of CVEs with verified exploitation in the subsequent 30 days, compared with CVSS-only and other transparent ranking baselines?

## Unit, index time and outcome

- Unit: one CVE observation in this benchmark version.
- Index time: `prediction_date`, the date/time when a simulated prioritization decision is made.
- Outcome: `exploited_within_30d = 1` only when independently sourced evidence documents an exploitation event in `(prediction_date, prediction_date + 30 days]`.
- Negative label: use 0 only when the observation source documents coverage through at least `prediction_date + 30 days`.
- Positive label: include `label_evidence_date` strictly after prediction time and no later than 30 days afterward.
- `label_source` is mandatory for every row.
- Censored/unknown outcome: exclude from this binary benchmark or design a separate survival/censoring analysis; do not encode it as 0.
- Current KEV membership must never be used to generate the outcome label. `in_kev_at_prediction` is only a feature describing what was known at index time.

## Candidate input variables and time alignment

- CVSS base score, CVSS version and `cvss_observed_at`.
- EPSS score, EPSS model generation and `epss_observed_at` from the exact historical snapshot.
- `in_kev_at_prediction` reconstructed from a dated KEV catalogue and `kev_snapshot_date`.
- `asset_criticality` from a documented rubric and `asset_assessed_at`.

The executable loader requires each non-null feature to have a source-observation timestamp no later than `prediction_date`. CVSS and EPSS version metadata are also checked. This is a minimum structural safeguard; the researcher must still verify that the source timestamp genuinely represents when the value became available.

## Sampling and partition strategy

1. Define the target population, sampling period, cohort criteria and exclusions before inspecting test performance.
2. Sort unique prediction dates and establish chronological 60% training, 20% validation and 20% test date windows.
3. Purge training rows unless their 30-day `label_window_end` is strictly earlier than the first validation prediction.
4. Purge validation rows unless their label window is strictly earlier than the first test prediction.
5. Keep all remaining test rows in the final 20% date window.
6. Require both target classes in every partition after purging.

This purge ensures that model training and threshold selection do not use labels whose outcome windows extend into the next evaluation period. The current benchmark requires one row per CVE; repeated CVEs require a pre-specified grouped-temporal split.

## Comparators and model

1. CVSS descending.
2. EPSS descending.
3. KEV-first then CVSS.
4. Predefined weighted rule (CVSS 0.35, EPSS 0.25, KEV 0.25, asset criticality 0.15; see code and report).
5. Logistic regression using the complete feature set.
6. Four single-feature ablations removing CVSS, EPSS, KEV or asset criticality, one at a time.

Preprocessing (median imputation with missingness indicators for numeric features, most-frequent imputation for binary features and standardization for numeric features) is fit on training data only. The logistic decision threshold is selected on validation data only and then applied once to the held-out test partition.

## Metrics and uncertainty

- Primary: average precision (the step-wise area under the precision-recall curve).
- Prioritization utility: precision@k and recall@k, with `k = min(10, ceil(10% of test rows))`, floored at 1.
- Secondary: ROC-AUC, Brier score and threshold-based precision/recall/F1.
- Calibration: quantile-binned calibration curve for each logistic model.
- Uncertainty: 95% bootstrap interval for average precision using prediction-date clusters, not independent row resampling.

## Reproducibility

Record dataset source, licence/terms, collection/retrieval times, raw snapshot hashes, data dictionary, label ledger, feature timestamps, EPSS model versions, exclusions, transformation-code version, Python/library versions, seed and all experiment parameters. Archive raw files and the dataset-audit JSON report. Do not tune against the test partition.

## Stopping and reporting rules

Report all pre-specified comparisons, intervals and negative findings. Do not claim superiority because one metric is numerically higher when uncertainty overlaps or sample size is insufficient. Report missingness, class counts, purge counts and any deviations from protocol. Synthetic data is exclusively for pipeline tests and prohibited as evidence for research hypotheses.

## Limitations

Public exploitation observations may have reporting delay, uneven coverage and confirmation bias. CVSS, EPSS and KEV use different concepts and source processes. Asset criticality requires a documented and context-specific rubric. Temporal splitting and timestamp validation reduce leakage but do not eliminate confounding, concept drift, sample selection bias or errors in source adjudication.
