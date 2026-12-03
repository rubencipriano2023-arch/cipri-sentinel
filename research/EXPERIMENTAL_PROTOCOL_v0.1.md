> **SUPERSEDED:** Historical protocol draft retained for research traceability. Use `EXPERIMENTAL_PROTOCOL_v1.0.md` for the current benchmark. The v0.1 split did not include the label-window purge now enforced in the v1.0 protocol.

# Experimental Protocol v0.1 — Draft for Pre-registration

**Status:** protocol draft. It must be frozen and timestamped before the final test partition is inspected on a sourced dataset.

## Research question

Does combining vulnerability intelligence and asset context improve the ranking of vulnerabilities likely to experience a verified exploitation event in the next 30 days, compared with CVSS-only prioritization?

## Unit, index time and outcome

- Unit: one CVE observation in this benchmark version.
- Index time: `prediction_date`, the date/time when a simulated prioritization decision is made.
- Outcome: `exploited_within_30d = 1` only when independently sourced evidence documents an exploitation event in `(prediction_date, prediction_date + 30 days]`.
- Negative label: use 0 only when the observation source has documented coverage through at least `prediction_date + 30 days`. The dataset must include `label_window_end` and `label_source`; the executable validator rejects a negative row with shorter coverage.
- Positive label: include `label_evidence_date` strictly after `prediction_date` and no later than `prediction_date + 30 days`; the validator rejects missing or out-of-window evidence dates.
- Censored/unknown outcome: exclude from this binary benchmark or design a separate survival/censoring analysis; do not encode it as 0.
- A current KEV flag must never be used to generate the outcome label. `in_kev_at_prediction` is only a feature describing what was known at index time.

## Candidate input variables

- `cvss_score` and `cvss_version_at_prediction`.
- `epss_score` and `epss_model_version` for the historical prediction date.
- `in_kev_at_prediction`, reconstructed from a dated catalogue snapshot.
- `asset_criticality`, based on a documented rubric known at prediction time.

The score version and timestamps are provenance metadata; the first benchmark model uses the numeric values and binary KEV indicator as predictors.

## Partition strategy

Use chronological unique-date partitions: 60% earliest dates for training, next 20% for validation and latest 20% for test. Do not split observations sharing a prediction date across partitions. Require both outcome classes in all three partitions. The current benchmark requires one row per CVE; repeated observations require a new grouped-temporal design.

## Comparators

1. CVSS descending.
2. EPSS descending.
3. KEV-first then CVSS.
4. Predefined weighted rule.
5. Logistic regression.
6. Logistic-regression feature ablations without CVSS, EPSS, KEV and asset criticality respectively.

## Primary and secondary metrics

- Primary: average precision (area under the precision-recall step curve).
- Prioritization utility: precision@k and recall@k, with k defined before test evaluation as 10% of the test set capped at 10 and floored at 1.
- Secondary: ROC-AUC, Brier score and threshold-based precision/recall/F1. The probability threshold is selected on validation data only.
- Uncertainty: bootstrap 95% interval for average precision on the held-out test data; report resampling method and valid-resample count.

## Ablation and sensitivity

The current executable benchmark implements the four single-feature ablations and validates 30-day outcome coverage and event-date evidence before fitting any model. Sensitivity to alternative weights, thresholds, observation windows and source definitions remains future work and must be specified before it is performed.

## Data governance and reproducibility

Record dataset source, licence/terms, retrieval time, source snapshot hashes, data dictionary, `label_window_end`, `label_evidence_date`, `label_source`, feature timestamps, EPSS model-version counts, transformation commit, package versions, seed and all exclusions. Keep raw source snapshots immutable. Do not overwrite or backfill current values into historical rows.

## Stopping and reporting rules

Do not repeatedly inspect the test partition while tuning features or hyperparameters. Report all pre-specified comparisons, including negative findings and confidence intervals. Any deviation from this protocol must be dated, justified and reported as exploratory. Synthetic data is exclusively for software pipeline tests and is prohibited as evidence for the research hypotheses.
