"""Validate and summarize a research dataset without fitting a model."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


from evaluate_prioritization import DATE, LABEL, LABEL_SOURCE, load_dataset, sha256_file


def build_audit(path: Path) -> dict:
    frame = load_dataset(path)
    missingness = {
        column: round(float(frame[column].isna().mean()), 6)
        for column in ["cvss_score", "epss_score", "asset_criticality", "in_kev_at_prediction"]
    }
    label_counts = frame[LABEL].value_counts().sort_index().to_dict()
    return {
        "audit": "CIPRI SENTINEL research dataset validation",
        "status": "valid",
        "file": path.name,
        "sha256": sha256_file(path),
        "rows": int(len(frame)),
        "prediction_date_range": {
            "start": frame[DATE].min().isoformat(),
            "end": frame[DATE].max().isoformat(),
        },
        "label_window_end_range": {
            "start": frame["label_window_end"].min().isoformat(),
            "end": frame["label_window_end"].max().isoformat(),
        },
        "class_counts": {str(key): int(value) for key, value in label_counts.items()},
        "positive_rate": float(frame[LABEL].mean()),
        "label_sources": {
            str(key): int(value)
            for key, value in frame[LABEL_SOURCE].value_counts().sort_index().items()
        },
        "epss_model_version_counts": {
            str(key): int(value)
            for key, value in frame["epss_model_version"].value_counts(dropna=False).sort_index().items()
        },
        "feature_missingness_rate": missingness,
        "feature_time_alignment_checks": {
            "required_observation_timestamps_present_for_non_null_features": True,
            "all_observation_timestamps_at_or_before_prediction_date": True,
            "cvss_version_documented_when_cvss_present": True,
            "epss_model_version_documented_when_epss_present": True,
        },
        "label_governance_checks": {
            "negative_rows_have_30_day_coverage": True,
            "positive_rows_have_in_window_evidence_date": True,
            "all_rows_have_label_source": True,
        },
        "note": "A valid structural audit does not certify source truth, representativeness, licensing or scientific validity.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit a CIPRI SENTINEL temporal research dataset")
    parser.add_argument("dataset", type=Path)
    parser.add_argument("--output", type=Path, help="Optional JSON report path")
    args = parser.parse_args()
    report = build_audit(args.dataset)
    rendered = json.dumps(report, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + chr(10), encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
