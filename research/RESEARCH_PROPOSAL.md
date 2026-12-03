# Research Proposal — CIPRI SENTINEL

## Provisional title

**Design, Implementation and Experimental Evaluation of an AI-Assisted Vulnerability Prioritization Framework**

## Abstract

Organizations receive vulnerability findings whose technical severity does not fully represent operational risk. This independent research project designs and evaluates a vulnerability-prioritization framework combining vulnerability severity, estimated exploitation likelihood, evidence of known exploitation and asset criticality. The artefact, CIPRI SENTINEL, provides a secure vulnerability register, public-source enrichment, auditable data-collection tools, a transparent ranking baseline and a reproducible machine-learning benchmark. The benchmark compares CVSS-only, EPSS-only, KEV-first, weighted-rule and logistic-regression approaches using time-aligned features and verified 30-day outcomes. It uses chronological partitions with a 30-day label-horizon purge, validation-only threshold selection and date-cluster bootstrap uncertainty intervals. No performance improvement is presumed. Hypotheses must be accepted or rejected based on a sourced, manually reviewed dataset and the frozen experimental protocol.

## Problem statement

Severity-only prioritization can produce a queue that does not adequately account for exploitation evidence, exploit likelihood or the importance of the affected asset. The research problem is whether a transparent, context-aware approach improves prioritization quality under defensible temporal evaluation conditions.

## Research question

To what extent does combining vulnerability indicators, exploitation probability and asset context improve prioritization of CVEs with verified exploitation in the subsequent 30 days, compared with CVSS-only and other transparent ranking baselines?

## Objectives

1. Review vulnerability scoring, exploitation prediction and risk-based vulnerability management literature.
2. Define a data model and provenance strategy for vulnerability intelligence and asset context.
3. Implement a secure, modular software artefact to register, enrich and explain vulnerability findings.
4. Establish transparent ranking baselines and an auditable public-data collection pipeline.
5. Train and evaluate supervised models on a sourced, manually reviewed and time-aligned dataset.
6. Compare approaches using metrics suitable for class imbalance and prioritization.
7. Evaluate calibration, robustness, explainability and operational latency where data and resources permit.
8. Publish reproducible scripts, configuration, dataset provenance and limitations.

## Hypotheses

- **H1:** A context-aware combined model achieves higher recall@k than a CVSS-only ranking baseline on a temporally held-out evaluation set.
- **H2:** A supervised model using CVSS, EPSS, KEV and asset context achieves higher average precision than the pre-registered non-ML baselines, subject to adequate data quality.
- **H3 (optional):** Explanations identifying feature contributions improve analyst comprehension in a controlled user evaluation. This requires a participant protocol and appropriate ethics review; it is not implemented or claimed in the current software release.

H1 and H2 are quantitative hypotheses. They are not supported or rejected by the synthetic fixture included in the repository.

## Scope and exclusions

In scope: vulnerability metadata, public threat intelligence, asset criticality, ranking, model evaluation and decision traceability. Out of scope: active vulnerability scanning, exploitation, penetration testing, automated remediation and claims of enterprise-grade certification.

## Methodology

The project uses Design Science Research to construct and evaluate the software artefact. The research process comprises problem identification, objectives, design and development, demonstration, evaluation and communication. A structured literature review protocol is documented separately. The executable experiment is specified in `EXPERIMENTAL_PROTOCOL_v1.0.md`.

The protocol requires point-in-time feature provenance, independently sourced 30-day outcome labels, a chronological 60/20/20 split with a 30-day label-horizon purge, pre-specified baselines and a validation-only probability threshold. Primary performance reporting uses average precision and top-k ranking metrics; uncertainty is estimated using prediction-date cluster bootstrap.

## Dataset schema and implementation

The machine-learning contract is documented in `ml-engine/DATA_DICTIONARY.md`. The implementation is `ml-engine/evaluate_prioritization.py`. It requires feature observation timestamps and source versions, rejects future-dated features, enforces label-window evidence and purges training/validation observations whose outcome windows cross the next split boundary. `audit_research_dataset.py` produces a SHA-256-bound structural and time-alignment report before fitting.

The repository contains only a fabricated dataset to exercise the code. A research-grade dataset has not yet been collected or manually adjudicated for this release. The public snapshot collector preserves upstream EPSS data and current CISA KEV data; current KEV files must not be used as if they were historical archives. NVD change history is preserved as raw events; numeric historical CVSS reconstruction is not automated.

## Validity threats

Potential threats include class imbalance, label delay, survivorship and reporting bias, source coverage differences, data leakage, changing threat landscape, CVE duplication, missing values, noisy asset criticality and dataset shift. Feature timestamps and purging reduce specific forms of temporal leakage but do not certify label truth or eliminate confounding. These risks must be documented and mitigated where possible.

## Expected contribution

The expected contribution is a reproducible implementation and an empirical assessment of context-aware vulnerability prioritization, including comparison between transparent rules and supervised learning. The contribution remains conditional on literature review quality and dataset validity; no novelty or performance claim should be made until the research is complete.

## Draft work plan

1. Complete and document the systematic literature review.
2. Define and freeze the target population, source coverage and label-adjudication process.
3. Collect point-in-time features and manually verify exploitation evidence.
4. Run structural audit and freeze the protocol.
5. Execute the benchmark once on the final held-out test set.
6. Conduct sensitivity/robustness analyses specified in advance.
7. Write results, discussion, limitations and conclusions from observed evidence.
