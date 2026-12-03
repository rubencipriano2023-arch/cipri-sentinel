import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evaluate_prioritization import chronological_split, ranking_metrics, load_dataset


def make_frame(rows=30):
    # Keep prediction dates more than 30 days apart so every labelled window
    # can mature before the next temporal split boundary.
    dates = pd.date_range("2023-01-01", periods=rows, freq="45D", tz="UTC")
    return pd.DataFrame({
        "prediction_date": dates,
        "label_window_end": dates + pd.Timedelta(days=30),
        "label_evidence_date": [dates[i] + pd.Timedelta(days=5) if i % 2 else pd.NaT for i in range(rows)],
        "label_source": ["test-fixture"] * rows,
        "cvss_score": np.linspace(2, 9, rows),
        "cvss_version_at_prediction": ["3.1"] * rows,
        "cvss_observed_at": dates,
        "epss_score": np.linspace(0.01, 0.8, rows),
        "epss_model_version": ["test-v1"] * rows,
        "epss_observed_at": dates,
        "asset_criticality": [1 + (i % 5) for i in range(rows)],
        "asset_assessed_at": dates,
        "in_kev_at_prediction": [i % 2 for i in range(rows)],
        "kev_snapshot_date": dates,
        "exploited_within_30d": [i % 2 for i in range(rows)],
    })


def test_chronological_split_has_disjoint_date_ranges():
    frame = make_frame()
    train, validation, test, ranges = chronological_split(frame)
    assert train.prediction_date.max() < validation.prediction_date.min()
    assert validation.prediction_date.max() < test.prediction_date.min()
    assert (train.label_window_end < validation.prediction_date.min()).all()
    assert (validation.label_window_end < test.prediction_date.min()).all()
    assert ranges["purged_train_rows"] >= 0
    assert ranges["purged_validation_rows"] >= 0
    assert "purge_policy" in ranges


def test_ranking_metrics_are_bounded():
    result = ranking_metrics(np.array([1, 0, 1, 0]), np.array([0.9, 0.8, 0.7, 0.1]), 2)
    assert result["precision_at_k"] == 0.5
    assert result["recall_at_k"] == 0.5


def test_load_dataset_rejects_bad_label(tmp_path):
    frame = make_frame()
    frame.loc[0, "exploited_within_30d"] = 2
    file = tmp_path / "bad.csv"
    frame.to_csv(file, index=False)
    with pytest.raises(ValueError, match="binary 0/1"):
        load_dataset(file)


def test_load_dataset_rejects_duplicate_cve(tmp_path):
    frame = make_frame()
    frame["cve_id"] = ["CVE-2024-1234"] * len(frame)
    file = tmp_path / "dupe.csv"
    frame.to_csv(file, index=False)
    with pytest.raises(ValueError, match="Each CVE must occur once"):
        load_dataset(file)


def test_load_dataset_rejects_negative_without_full_label_window(tmp_path):
    frame = make_frame()
    frame.loc[0, "exploited_within_30d"] = 0
    frame.loc[0, "label_evidence_date"] = pd.NaT
    frame.loc[0, "label_window_end"] = frame.loc[0, "prediction_date"] + pd.Timedelta(days=12)
    file = tmp_path / "censored-negative.csv"
    frame.to_csv(file, index=False)
    with pytest.raises(ValueError, match="30 days of documented observation coverage"):
        load_dataset(file)


def test_load_dataset_rejects_positive_evidence_outside_label_horizon(tmp_path):
    frame = make_frame()
    frame.loc[1, "label_evidence_date"] = frame.loc[1, "prediction_date"] + pd.Timedelta(days=31)
    file = tmp_path / "late-positive.csv"
    frame.to_csv(file, index=False)
    with pytest.raises(ValueError, match=r"within \(prediction_date"):
        load_dataset(file)


def test_load_dataset_requires_label_source(tmp_path):
    frame = make_frame()
    frame.loc[0, "label_source"] = ""
    file = tmp_path / "missing-source.csv"
    frame.to_csv(file, index=False)
    with pytest.raises(ValueError, match="label_source must be documented"):
        load_dataset(file)


def test_load_dataset_rejects_feature_timestamp_after_prediction_date(tmp_path):
    frame = make_frame()
    frame.loc[0, "epss_observed_at"] = frame.loc[0, "prediction_date"] + pd.Timedelta(days=1)
    file = tmp_path / "future-feature.csv"
    frame.to_csv(file, index=False)
    with pytest.raises(ValueError, match="epss_observed_at cannot be later"):
        load_dataset(file)


def test_load_dataset_requires_feature_observation_timestamp(tmp_path):
    frame = make_frame()
    frame.loc[0, "cvss_observed_at"] = pd.NaT
    file = tmp_path / "missing-feature-time.csv"
    frame.to_csv(file, index=False)
    with pytest.raises(ValueError, match="cvss_observed_at is required"):
        load_dataset(file)


def test_load_dataset_requires_cvss_version_when_cvss_present(tmp_path):
    frame = make_frame()
    frame.loc[0, "cvss_version_at_prediction"] = ""
    file = tmp_path / "missing-cvss-version.csv"
    frame.to_csv(file, index=False)
    with pytest.raises(ValueError, match="cvss_version_at_prediction is required"):
        load_dataset(file)


def test_bootstrap_uses_date_clusters():
    from evaluate_prioritization import bootstrap_ap_ci
    y = np.array([0, 1, 0, 1, 0, 1, 0, 1])
    scores = np.array([0.1, 0.9, 0.2, 0.8, 0.3, 0.7, 0.4, 0.6])
    groups = np.array(["d1", "d1", "d2", "d2", "d3", "d3", "d4", "d4"])
    result = bootstrap_ap_ci(y, scores, seed=7, iterations=100, groups=groups)
    assert result["method"] == "cluster_bootstrap_by_prediction_date"
    assert result["valid_resamples"] >= 30
