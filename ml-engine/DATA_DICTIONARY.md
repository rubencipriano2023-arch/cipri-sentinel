# Dataset contract and label governance — v1.1.0

The benchmark expects one row per CVE observation. The current implementation rejects repeated CVE identifiers; repeated observations require a separate grouped-temporal validation design.

## Required columns

| Column | Type / range | Meaning | Required validation |
|---|---|---|---|
| `cve_id` | optional string, unique when supplied | CVE identifier | Duplicate identifiers are rejected |
| `prediction_date` | ISO date/timestamp | Time at which a prediction would have been made | Valid UTC-parsable timestamp |
| `cvss_score` | nullable float, 0–10 | CVSS base score available at prediction time | Must have `cvss_observed_at` and `cvss_version_at_prediction` |
| `cvss_version_at_prediction` | string | CVSS version used for the score (for example 3.1 or 4.0) | Required when CVSS is present |
| `cvss_observed_at` | nullable ISO timestamp | Time the CVSS value became available | Must be present when CVSS is present and must not be later than `prediction_date` |
| `epss_score` | nullable float, 0–1 | EPSS probability for the prediction date | Must have `epss_observed_at` and a known `epss_model_version` |
| `epss_model_version` | string | EPSS model generation associated with the score | Required and cannot be `unknown` when EPSS is present |
| `epss_observed_at` | nullable ISO timestamp | Publication/observation time of the historical EPSS value | Must be present when EPSS is present and must not be later than `prediction_date` |
| `asset_criticality` | nullable integer/float, 1–5 | Documented asset importance | Must have `asset_assessed_at` when present |
| `asset_assessed_at` | nullable ISO timestamp | Effective date/time of the asset classification | Must not be later than `prediction_date` |
| `in_kev_at_prediction` | nullable 0/1 | Whether the CVE was in CISA KEV at prediction time | Must have `kev_snapshot_date` when present |
| `kev_snapshot_date` | nullable ISO timestamp | Date of the KEV snapshot used to determine membership | Must not be later than `prediction_date` |
| `label_window_end` | ISO date/timestamp | Last date through which the outcome source was observed | Required; negative labels need coverage through at least `prediction_date + 30 days` |
| `label_evidence_date` | nullable ISO date/timestamp | Date of independently verified exploitation evidence | Required for positive labels; within `(prediction_date, prediction_date + 30 days]`; blank for negatives |
| `label_source` | non-empty string | Source/observation system used to adjudicate the label | Required for every row, including basis for negative-label coverage |
| `exploited_within_30d` | 0/1 | Verified exploitation event during the 30 days after prediction time | Positive requires evidence date; negative requires complete 30-day observation coverage |

## Feature time-alignment rules

The executable loader enforces that each non-null feature has an explicit observation timestamp and that timestamp is at or before `prediction_date`. CVSS records also require a CVSS version; EPSS records require a known EPSS model generation. These checks reduce temporal leakage caused by inserting today's score into a historical prediction row.

Timestamps are parsed as UTC-aware values. Keep all source timestamps in UTC and do not strip timezone offsets during data preparation. An observation date alone may be used only when the source provides date-level, not time-level, resolution; document that limitation in the cohort ledger.

## Label protocol

For each row, define a prediction timestamp `t`. Label 1 only when an independently sourced exploitation event is observed in `(t, t + 30 days]`; record that event in `label_evidence_date`. Label 0 only when the observation source has documented coverage through at least `t + 30 days`; record that end in `label_window_end`. `label_source` must identify the source/observation system for every row. Otherwise exclude the observation or model the outcome as unknown/censored.

A CVE already present in KEV at `t` is not automatically a positive target. Its presence is only a feature representing information available at prediction time. Define whether the target is first observed exploitation, subsequent exploitation, or another bounded event. Do not mix those targets.

## Temporal partition and purge

The benchmark first defines chronological 60/20/20 date windows. It then purges training rows whose `label_window_end` is not strictly earlier than the first validation prediction, and validation rows whose `label_window_end` is not strictly earlier than the first test prediction. This prevents a 30-day outcome window from crossing the next partition boundary. The report records both purge counts and label-window cutoffs. The split fails when any partition lacks both target classes after purging.

## Data-quality requirements

- Preserve raw source snapshots and their hashes; never overwrite historical observations with current values.
- Record source URLs, source version, licence/terms, retrieval time, feature timestamp and transformation code version.
- Keep raw, cleaned, derived and labelled data in separate locations.
- Resolve duplicate CVEs before modelling. If multiple observations per CVE are required, redesign validation to group by CVE and prevent entity leakage.
- Treat missing values as missing, not as evidence of no risk. Report missingness by date and target class.
- Do not interpret absence of public exploitation reporting as proof that no exploitation occurred.
- A dataset passing the executable audit has passed structural and time-alignment checks only. It has not been certified as representative, complete, unbiased, legally reusable or scientifically valid.

## Synthetic demonstration data

`datasets/synthetic_temporal_demo.csv` is fabricated only to check parsing, time-alignment checks, temporal purging, training and metric generation. It is not sourced data and must never appear in thesis results, claims, conclusions or operational decisions.
