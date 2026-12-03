# Public data collection and snapshot provenance

CIPRI SENTINEL v1.1.0 includes `collect_public_snapshots.py`, a reproducible collector for public FIRST EPSS and CISA KEV data.

## Why snapshots matter

A historical experiment must use values that were observable at the prediction time. Replacing an old EPSS value with today's score creates temporal leakage. FIRST publishes daily EPSS CSV files and maintains a historical archive. FIRST also documents model-generation changes (v1–v5); these changes can shift score distributions independently of a CVE's characteristics.

The collector stores the compressed EPSS source bytes as provided, validates the gzip/CSV structure, records the source URL and SHA-256 digest, and writes a collection manifest. It also optionally saves the current CISA KEV JSON feed as a separate dated snapshot.

## Installation

```bash
cd ml-engine
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Collect one EPSS day and the current CISA KEV catalogue

Choose a date that FIRST has published. On 3 December 2026, for example:

```bash
python collect_public_snapshots.py --date 2026-12-02
```

## Collect a daily historical range

```bash
python collect_public_snapshots.py \
  --start-date 2026-10-01 \
  --end-date 2026-10-31 \
  --step-days 1
```

Use `--step-days 7` for a weekly sample. The collector does not silently substitute a neighbouring date when a snapshot is missing; missing dates are recorded in the manifest.

## Collect NVD change history for a CVE cohort

Create a UTF-8 text file with one CVE identifier per line (commas and semicolons are also accepted). Lines beginning with `#` are comments. Then run:

```bash
python collect_public_snapshots.py \
  --date 2026-12-02 \
  --nvd-cve-file ../research/cohort-cves.txt
```

Set `NVD_API_KEY` in the environment or pass `--nvd-api-key`. Without a key, the collector waits six seconds between NVD requests; with a key, the default interval is 0.7 seconds. A batch contains at most 100 CVE IDs, and NVD history responses are paginated and saved page by page. Do not lower the configured interval below 0.6 seconds.

NVD change-history events can help locate when CVSS-related record changes were made. The collector stores the unmodified JSON responses; it does not yet convert historical vector strings into reconstructed numeric CVSS scores. NVD notes that older CVE records may have less complete change-history detail, especially before 2015. Any reconstructed value must be verified against the event sequence and recorded as derived data, not presented as an original NVD field.

To flatten preserved NVD history pages into a reviewable event table (without reconstructing scores):

```bash
python export_nvd_history.py data/raw/nvd-history --output artifacts/nvd_change_history.csv
```

The export includes each event/detail, the source filename and SHA-256, and a sidecar manifest. A CVSS vector remains a source string; a researcher must review additions, modifications and removals in chronological order before deriving a numeric score.

## Output layout

```text
data/raw/
├── epss/
│   └── 2026/epss_scores-2026-12-02.csv.gz
├── kev/
│   └── known_exploited_vulnerabilities-2026-12-03.json
├── nvd-history/
│   └── cve-history-batch-0001-page-0001.json
└── manifests/
    └── collection-2026-12-03.json
```

The `--out-dir` option changes this location. `--skip-kev` collects only EPSS. Existing snapshots are reused by default; `--overwrite` explicitly replaces them after a successful download and validation.

## Research cautions

1. EPSS scores estimate the probability of observed exploitation in the 30 days following score publication. They are predictors, not observed exploitation labels.
2. FIRST EPSS model versions have changed over time. Preserve `epss_model_version` and do not pool across generations without an explicit analysis of the shift.
3. The current CISA KEV catalogue is not a historical archive of every past catalogue state. A current KEV download is not proof of what CISA listed at a previous prediction timestamp. For historical `in_kev_at_prediction`, acquire dated KEV catalogue snapshots or another defensible historical record.
4. A KEV `dateAdded` field can support a narrowly defined *first CISA catalogue inclusion* target, but it does not represent every exploitation event. Do not silently relabel `exploited_within_30d` using KEV inclusion. If that proxy is studied, give it a distinct target name and discuss curation/observation delay.
5. Historical CVSS values and asset criticality must also be time-aligned. Current NVD records and present-day asset classifications must not be backfilled into older observations.
6. Preserve licence/terms and attribution with any downstream dataset. The collector records URLs, retrieval time and hashes but does not make licensing decisions for the researcher.

## Source references

- FIRST EPSS data access, daily CSV, historical archive and model-generation dates: <https://www.first.org/epss/data>
- FIRST EPSS API reference, including historical date queries: <https://api.first.org/epss/>
- Official historical EPSS archive: <https://github.com/empiricalsec/epss_scores>
- CISA Known Exploited Vulnerabilities catalogue and JSON feed: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
- NVD CVE and CVE Change History API 2.0 documentation: <https://nvd.nist.gov/developers/vulnerabilities>


## NVD Change History schema note — 26 August 2026

NIST's 26 August 2026 technical update states that affected-product history entries may no longer embed the full affected JSON payload and can instead include a GitHub URL pointing to the CVE record. The collector deliberately preserves raw JSON pages. Consumers must treat `oldValue`, `newValue` and nested event details as polymorphic values and must not assume that every `Affected` event contains an embedded product list. The event CSV export is an audit/indexing representation, not a full historical-state reconstruction. See `research/SOURCE_CATALOG.md` and <https://www.nist.gov/itl/nvd>.
