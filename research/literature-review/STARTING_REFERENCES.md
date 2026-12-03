# Starting References and Primary Technical Sources

These sources are a starting bibliography, not a completed systematic literature review. Verify editions, access dates and citation formatting before final submission.

1. Hevner, A. R., March, S. T., Park, J., & Ram, S. (2004). Design Science in Information Systems Research. *MIS Quarterly, 28*(1), 75–105. https://doi.org/10.2307/25148625
2. Peffers, K., Tuunanen, T., Rothenberger, M. A., & Chatterjee, S. (2007). A Design Science Research Methodology for Information Systems Research. *Journal of Management Information Systems, 24*(3), 45–77. https://doi.org/10.2753/MIS0742-1222240302
3. Saito, T., & Rehmsmeier, M. (2015). The Precision-Recall Plot Is More Informative than the ROC Plot When Evaluating Binary Classifiers on Imbalanced Datasets. *PLOS ONE, 10*(3), e0118432. https://doi.org/10.1371/journal.pone.0118432
4. FIRST. Exploit Prediction Scoring System (EPSS), official documentation and data. https://www.first.org/epss/
5. FIRST. Common Vulnerability Scoring System (CVSS), official specifications. https://www.first.org/cvss/
6. NIST. National Vulnerability Database (NVD), API and data documentation. https://nvd.nist.gov/developers
7. CISA. Known Exploited Vulnerabilities Catalog. https://www.cisa.gov/known-exploited-vulnerabilities-catalog
8. MITRE. ATT&CK knowledge base. https://attack.mitre.org/

## Literature review questions

- How is exploitation likelihood estimated and calibrated?
- What is the empirical value and limitation of EPSS and KEV for prioritization?
- How do asset context and business criticality enter risk models?
- Which evaluation designs avoid temporal leakage?
- Which metrics best represent analyst triage capacity and top-k prioritization?
- What explainability methods are appropriate for the selected model class?

9. Jacobs, J., Romanosky, S., Edwards, B., Adjerid, I., & Roytman, M. (2021). Exploit Prediction Scoring System (EPSS). *Digital Threats: Research and Practice, 2*(3), Article 20. https://doi.org/10.1145/3436242
10. FIRST. (n.d.). *EPSS API documentation*. https://api.first.org/epss/
11. FIRST. (n.d.). *EPSS historical data and model-version notes*. https://www.first.org/epss/data
12. NIST National Vulnerability Database. (n.d.). *Vulnerability APIs*. https://nvd.nist.gov/developers/vulnerabilities
13. NIST National Vulnerability Database. (n.d.). *Vulnerability metrics and CVSS versions*. https://nvd.nist.gov/vuln-metrics/cvss
14. CISA. (n.d.). *Known Exploited Vulnerabilities Catalog*. https://www.cisa.gov/known-exploited-vulnerabilities-catalog

## Current implementation notes (checked 3 December 2026)

- FIRST's current EPSS data documentation reports that EPSS v5 began on 15 June 2026. Historical experiments should preserve the model version and daily score date rather than treating all historical EPSS scores as one stationary series.
- EPSS estimates the probability of observed exploitation activity within the next 30 days; it is not an environment-specific impact or complete risk score.
- NVD documents CVSS v2, v3.x and v4.0 enrichment. CVSS is a severity measure, not itself a complete risk measure.
- The CISA KEV JSON feed is retrieved read-only by the connector. The current connector caches the full catalogue in memory for one hour and stores the catalogue version/date when available.

Verify the latest API schemas, data terms, release versions and access dates again before thesis submission. This bibliography remains a starting list, not a systematic literature review.

These technical sources document data/API behaviour; they do not substitute for peer-reviewed literature or a completed systematic review.
