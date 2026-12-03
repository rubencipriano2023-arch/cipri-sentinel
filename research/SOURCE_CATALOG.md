# External source catalogue and attribution

**Checked:** 3 December 2026. Re-check source terms and API schemas immediately before dataset release or academic submission.

| Source | Used for | Important interpretation / terms |
|---|---|---|
| NIST National Vulnerability Database | CVE metadata and CVE Change History API | Preserve original JSON and retrieval metadata. NVD history records have changed over time; older records may be less complete. |
| FIRST EPSS | Daily exploitation-probability estimates and historical snapshots | EPSS is a probability estimate for exploitation activity in the next 30 days, not asset impact or a full risk score. FIRST requests attribution when EPSS data is used. Preserve score date and model generation. |
| FIRST CVSS | Severity scoring terminology/specification | CVSS is owned by FIRST; distinguish Base from Threat/Environmental variants, record version and vector where available. |
| CISA KEV | Known Exploited Vulnerabilities catalogue | The catalogue identifies known exploited vulnerabilities; `dateAdded` is catalogue-addition date, not necessarily first exploitation. Verify upstream data terms before redistribution. |
| MITRE ATT&CK | Optional terminology/context for adversary techniques | ATT&CK is a knowledge base, not an exploitation outcome label. Verify applicable usage/branding terms before redistributing extracted content. |

## Official and primary references

1. NIST NVD, *Vulnerability APIs*: <https://nvd.nist.gov/developers/vulnerabilities>. The CVE Change History API 2.0 documents `cveIds` and pagination. Accessed 2026-12-03.
2. NIST NVD, *Technical Update: NVD SSVC and affected data delivery* (2026-08-26): <https://www.nist.gov/itl/nvd>. Affected-product change-history entries may refer to a CVE record on GitHub instead of embedding the full affected payload. Accessed 2026-12-03.
3. FIRST, *Exploit Prediction Scoring System*: <https://www.first.org/epss/>. Accessed 2026-12-03.
4. FIRST, *EPSS FAQ*: <https://www.first.org/epss/faq>. Accessed 2026-12-03.
5. FIRST, *EPSS data and model versions*: <https://www.first.org/epss/data>. Accessed 2026-12-03.
6. FIRST, *CVSS v4.0 Specification*: <https://www.first.org/cvss/v4.0/specification-document>. Accessed 2026-12-03.
7. CISA, *Known Exploited Vulnerabilities Catalog*: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>. Accessed 2026-12-03.
8. CISA, *kev-data repository*: <https://github.com/cisagov/kev-data>. Accessed 2026-12-03.
9. Jacobs, J., Romanosky, S., Edwards, B., Adjerid, I., & Roytman, M. (2021). Exploit Prediction Scoring System (EPSS). *Digital Threats: Research and Practice*, 2(3), Article 20. <https://doi.org/10.1145/3436242>.
10. Peffers, K., Tuunanen, T., Rothenberger, M. A., & Chatterjee, S. (2007). A Design Science Research Methodology for Information Systems Research. *Journal of Management Information Systems*, 24(3), 45–77. <https://doi.org/10.2753/MIS0742-1222240302>.
11. Hevner, A. R., March, S. T., Park, J., & Ram, S. (2004). Design Science in Information Systems Research. *MIS Quarterly*, 28(1), 75–105. <https://doi.org/10.2307/25148625>.
12. Saito, T., & Rehmsmeier, M. (2015). The Precision-Recall Plot Is More Informative than the ROC Plot When Evaluating Binary Classifiers on Imbalanced Datasets. *PLOS ONE*, 10(3), e0118432. <https://doi.org/10.1371/journal.pone.0118432>.

## NVD change-history compatibility note

The NVD technical update dated 2026-08-26 states that change-history entries for affected-product data can contain a GitHub link to the CVE record rather than the previous full embedded payload. The collector/exporter therefore preserve raw source objects and must treat nested old/new values as polymorphic. A flattened export is an audit aid; it is not a canonical reconstruction of all historical CVE states.

## Attribution snippets

- EPSS: identify FIRST/EPSS as the source, retain the score date and model generation, and cite the EPSS project/papers.
- CVSS: identify the CVSS version and metric group; include the vector string when publishing a derived CVSS score where available, and attribute FIRST.
- KEV: identify CISA as the authoritative catalogue source; use the upstream repository only as a transparent data-history convenience and cite it.
- NVD: cite NIST/NVD and record API retrieval date and query parameters.
