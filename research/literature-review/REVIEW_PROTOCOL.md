# Literature Review Protocol — Draft

**Status:** search protocol prepared; the systematic/structured review has not yet been executed. Do not describe this file as completed literature-review evidence.

## Review objective

Identify how vulnerability severity, exploitation likelihood, known exploitation evidence and asset context are combined for vulnerability prioritization, and how such approaches are evaluated under temporal and class-imbalance constraints.

## Review questions

- RQ-LR1: Which signals are used to estimate exploitation likelihood or remediation priority?
- RQ-LR2: How do studies combine CVSS, EPSS, KEV and environment-specific impact/context?
- RQ-LR3: Which temporal validation designs reduce leakage in vulnerability-exploitation prediction?
- RQ-LR4: Which metrics represent prioritization utility under analyst capacity constraints?
- RQ-LR5: How are calibration, uncertainty and explainability assessed?

## Sources to search

Prioritize ACM Digital Library, IEEE Xplore, Scopus or Web of Science (where institutional access exists), SpringerLink, ScienceDirect and peer-reviewed proceedings. Use Google Scholar for discovery and citation chaining, not as the only evidence source. Include primary technical specifications from FIRST, NIST/NVD, CISA and MITRE for definitions and dataset provenance.

## Search strings (adapt syntax per database)

1. `("vulnerability prioritization" OR "risk-based vulnerability management") AND (CVSS OR EPSS OR "known exploited")`
2. `("exploit prediction" OR "vulnerability exploitation prediction") AND (machine learning OR classification OR probability)`
3. `("vulnerability management" AND asset criticality AND prioritization)`
4. `("temporal validation" OR "time-aware evaluation" OR "data leakage") AND vulnerability AND exploitation`
5. `(calibration OR "precision-recall" OR "top-k recall") AND vulnerability prioritization`

## Inclusion criteria

- Peer-reviewed research or authoritative primary documentation relevant to the review questions.
- Explicit methods, data sources, definitions or evaluation metrics.
- Studies of CVE-level exploitation, risk prioritization, vulnerability remediation or closely related security decision support.
- English-language full text, unless a translation is available and quality can be assessed.

## Exclusion criteria

- Vendor marketing without reproducible methods or transparent data.
- General cybersecurity AI material with no connection to vulnerability prioritization or exploitation prediction.
- Duplicate publications where a more complete version is available.
- Studies whose target/label cannot be understood or whose evaluation is too poorly described to assess.

## Screening and extraction

Record database, exact query, search date, result count, deduplication method, title/abstract decision and full-text decision. For each included study extract: citation, research objective, dataset/source period, unit of analysis, features, target definition, split strategy, class prevalence, baseline methods, metrics, calibration, explainability, limitations and relevance to this thesis.

## Quality assessment prompts

- Is the target event operationally defined and time-bounded?
- Are features available at the time the prediction is assumed to occur?
- Is temporal or entity leakage addressed?
- Are baselines and metrics appropriate to class imbalance and prioritization?
- Are dataset version, source coverage and label limitations reported?
- Are conclusions proportional to the evidence?

## Reporting

Use a documented flow of identified, deduplicated, screened, full-text assessed and included records. Preserve excluded-record reasons. Do not invent counts. A PRISMA-style flow diagram may be prepared only after the actual searches and screening are complete.
