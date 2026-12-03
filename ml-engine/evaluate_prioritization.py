"""Chronological benchmark for vulnerability-prioritization research.

Input contract:
  prediction_date: date when every feature was observable
  cvss_score: CVSS base score available at prediction_date (0..10)
  epss_score: EPSS value available at prediction_date (0..1)
  epss_model_version: upstream EPSS generation for that historical score
  asset_criticality: documented asset score (1..5)
  in_kev_at_prediction: KEV membership known at prediction_date (0/1)
  exploited_within_30d: target event observed in the following 30 days (0/1)

The script deliberately refuses a random split. It is an experimental tool, not
an operational risk engine. Dataset labels and source provenance must be audited
before interpreting any metric.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.calibration import calibration_curve
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

NUMERIC_FEATURES = ["cvss_score", "epss_score", "asset_criticality"]
BINARY_FEATURES = ["in_kev_at_prediction"]
FEATURES = NUMERIC_FEATURES + BINARY_FEATURES
LABEL = "exploited_within_30d"
DATE = "prediction_date"
LABEL_WINDOW_END = "label_window_end"
LABEL_EVIDENCE_DATE = "label_evidence_date"
LABEL_SOURCE = "label_source"
FEATURE_OBSERVATION_COLUMNS = {
    "cvss_score": "cvss_observed_at",
    "epss_score": "epss_observed_at",
    "asset_criticality": "asset_assessed_at",
    "in_kev_at_prediction": "kev_snapshot_date",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_dataset(path: Path) -> pd.DataFrame:
    frame = pd.read_csv(path)
    required = {
        DATE, LABEL, LABEL_WINDOW_END, LABEL_EVIDENCE_DATE, LABEL_SOURCE,
        "epss_model_version", "cvss_version_at_prediction", *FEATURES,
        *FEATURE_OBSERVATION_COLUMNS.values(),
    }
    missing = required.difference(frame.columns)
    if missing:
        raise ValueError(f"Missing required columns: {', '.join(sorted(missing))}")
    frame = frame.copy()
    frame[DATE] = pd.to_datetime(frame[DATE], errors="coerce", utc=True)
    raw_window_end = frame[LABEL_WINDOW_END].copy()
    raw_evidence_date = frame[LABEL_EVIDENCE_DATE].copy()
    frame[LABEL_WINDOW_END] = pd.to_datetime(frame[LABEL_WINDOW_END], errors="coerce", utc=True)
    frame[LABEL_EVIDENCE_DATE] = pd.to_datetime(frame[LABEL_EVIDENCE_DATE], errors="coerce", utc=True)
    raw_observation_dates = {column: frame[column].copy() for column in FEATURE_OBSERVATION_COLUMNS.values()}
    for column in FEATURE_OBSERVATION_COLUMNS.values():
        parsed = pd.to_datetime(frame[column], errors="coerce", utc=True)
        raw = raw_observation_dates[column]
        invalid = raw.notna() & raw.astype(str).str.strip().ne("") & parsed.isna()
        if invalid.any():
            raise ValueError(f"{column} contains invalid timestamps")
        frame[column] = parsed
    frame["cvss_version_at_prediction"] = frame["cvss_version_at_prediction"].fillna("").astype(str).str.strip()
    frame[LABEL_SOURCE] = frame[LABEL_SOURCE].fillna("").astype(str).str.strip()
    frame["epss_model_version"] = frame["epss_model_version"].fillna("unknown").astype(str)
    if frame[DATE].isna().any():
        raise ValueError("prediction_date contains missing or invalid dates")
    if frame[LABEL_WINDOW_END].isna().any():
        raise ValueError("label_window_end contains missing or invalid dates")
    invalid_evidence_date = raw_evidence_date.notna() & raw_evidence_date.astype(str).str.strip().ne("") & frame[LABEL_EVIDENCE_DATE].isna()
    if invalid_evidence_date.any():
        raise ValueError("label_evidence_date contains invalid dates")
    if frame[LABEL_SOURCE].eq("").any():
        raise ValueError("label_source must be documented for every row")
    for column in FEATURES + [LABEL]:
        frame[column] = pd.to_numeric(frame[column], errors="coerce")
    if frame[LABEL].isna().any() or not set(frame[LABEL].unique()).issubset({0, 1}):
        raise ValueError("exploited_within_30d must contain only binary 0/1 labels")
    if frame[LABEL].nunique() != 2:
        raise ValueError("Dataset must contain both target classes")
    if (frame[LABEL_WINDOW_END] < frame[DATE]).any():
        raise ValueError("label_window_end cannot precede prediction_date")
    horizon_end = frame[DATE] + pd.Timedelta(days=30)
    negative = frame[LABEL].eq(0)
    positive = frame[LABEL].eq(1)
    if (frame.loc[negative, LABEL_WINDOW_END] < horizon_end.loc[negative]).any():
        raise ValueError("Negative labels require at least 30 days of documented observation coverage")
    evidence = frame[LABEL_EVIDENCE_DATE]
    if evidence.loc[positive].isna().any():
        raise ValueError("Positive labels require label_evidence_date")
    if ((evidence.loc[positive] <= frame.loc[positive, DATE]) | (evidence.loc[positive] > horizon_end.loc[positive])).any():
        raise ValueError("Positive label evidence must fall within (prediction_date, prediction_date + 30 days]")
    if evidence.loc[negative].notna().any():
        raise ValueError("Negative labels must not contain a positive label_evidence_date")
    if (frame.loc[positive, LABEL_WINDOW_END] < evidence.loc[positive]).any():
        raise ValueError("label_window_end cannot precede its positive evidence date")
    if not frame["cvss_score"].dropna().between(0, 10).all():
        raise ValueError("cvss_score must be between 0 and 10")
    if not frame["epss_score"].dropna().between(0, 1).all():
        raise ValueError("epss_score must be between 0 and 1")
    if not frame["asset_criticality"].dropna().between(1, 5).all():
        raise ValueError("asset_criticality must be between 1 and 5")
    if not frame["in_kev_at_prediction"].dropna().isin([0, 1]).all():
        raise ValueError("in_kev_at_prediction must contain only 0/1 values")
    if frame[FEATURES].isna().all(axis=1).any():
        raise ValueError("At least one row has no available feature values")

    # Enforce as-of feature availability instead of trusting a column-name convention.
    for feature, observed_column in FEATURE_OBSERVATION_COLUMNS.items():
        has_feature = frame[feature].notna()
        missing_timestamp = has_feature & frame[observed_column].isna()
        if missing_timestamp.any():
            raise ValueError(f"{observed_column} is required when {feature} is present")
        future_timestamp = frame[observed_column].notna() & (frame[observed_column] > frame[DATE])
        if future_timestamp.any():
            raise ValueError(f"{observed_column} cannot be later than prediction_date")
    cvss_present = frame["cvss_score"].notna()
    if (cvss_present & frame["cvss_version_at_prediction"].eq("")).any():
        raise ValueError("cvss_version_at_prediction is required when cvss_score is present")
    epss_present = frame["epss_score"].notna()
    if (epss_present & frame["epss_model_version"].str.lower().isin(["", "unknown", "none", "nan"])).any():
        raise ValueError("A known epss_model_version is required when epss_score is present")
    if "cve_id" in frame.columns and frame["cve_id"].duplicated().any():
        raise ValueError("Each CVE must occur once; repeated CVEs need a documented grouped design")
    return frame.sort_values([DATE], kind="mergesort").reset_index(drop=True)


def chronological_split(frame: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Create chronological 60/20/20 partitions with a 30-day label-horizon purge.

    Training labels must have fully matured before the first validation prediction;
    validation labels must have matured before the first test prediction. This
    prevents future outcome windows from crossing model-selection boundaries.
    """
    unique_dates = pd.Index(frame[DATE].drop_duplicates().sort_values())
    if len(unique_dates) < 10:
        raise ValueError("At least 10 distinct prediction dates are required for a temporal split")
    train_idx = max(1, int(np.floor(len(unique_dates) * 0.60)))
    validation_idx = max(train_idx + 1, int(np.floor(len(unique_dates) * 0.80)))
    if validation_idx >= len(unique_dates):
        raise ValueError("Not enough distinct dates to create train/validation/test partitions")

    train_cutoff = unique_dates[train_idx]
    validation_cutoff = unique_dates[validation_idx]
    train_candidates = frame[frame[DATE] < train_cutoff].copy()
    validation_candidates = frame[(frame[DATE] >= train_cutoff) & (frame[DATE] < validation_cutoff)].copy()
    test = frame[frame[DATE] >= validation_cutoff].copy()

    train = train_candidates[train_candidates[LABEL_WINDOW_END] < train_cutoff].copy()
    validation = validation_candidates[validation_candidates[LABEL_WINDOW_END] < validation_cutoff].copy()
    purged_train = len(train_candidates) - len(train)
    purged_validation = len(validation_candidates) - len(validation)

    for name, part in (("train", train), ("validation", validation), ("test", test)):
        if part.empty or part[LABEL].nunique() != 2:
            raise ValueError(
                f"The {name} partition must contain rows from both target classes after the 30-day label-horizon purge"
            )
    if not (train[LABEL_WINDOW_END] < validation[DATE].min()).all():
        raise AssertionError("Training label windows overlap the validation prediction period")
    if not (validation[LABEL_WINDOW_END] < test[DATE].min()).all():
        raise AssertionError("Validation label windows overlap the test prediction period")

    dates: dict[str, Any] = {
        "train_start": train[DATE].min().date().isoformat(),
        "train_end": train[DATE].max().date().isoformat(),
        "validation_start": validation[DATE].min().date().isoformat(),
        "validation_end": validation[DATE].max().date().isoformat(),
        "test_start": test[DATE].min().date().isoformat(),
        "test_end": test[DATE].max().date().isoformat(),
        "train_label_window_max_end": train[LABEL_WINDOW_END].max().date().isoformat(),
        "validation_label_window_max_end": validation[LABEL_WINDOW_END].max().date().isoformat(),
        "first_validation_prediction": train_cutoff.date().isoformat(),
        "first_test_prediction": validation_cutoff.date().isoformat(),
        "purged_train_rows": int(purged_train),
        "purged_validation_rows": int(purged_validation),
        "purge_policy": "label_window_end must be strictly earlier than the next partition's first prediction timestamp",
    }
    return train, validation, test, dates
def make_model(seed: int, selected_features: list[str] | None = None) -> Pipeline:
    selected = selected_features or FEATURES
    numeric_features = [name for name in NUMERIC_FEATURES if name in selected]
    binary_features = [name for name in BINARY_FEATURES if name in selected]
    transformers = []
    if numeric_features:
        numeric = Pipeline(
            steps=[
                ("imputer", SimpleImputer(strategy="median", add_indicator=True)),
                ("scaler", StandardScaler()),
            ]
        )
        transformers.append(("numeric", numeric, numeric_features))
    if binary_features:
        binary = Pipeline(steps=[("imputer", SimpleImputer(strategy="most_frequent"))])
        transformers.append(("binary", binary, binary_features))
    preprocessor = ColumnTransformer(transformers=transformers)
    return Pipeline(
        steps=[
            ("features", preprocessor),
            ("classifier", LogisticRegression(max_iter=3000, random_state=seed)),
        ]
    )


def select_f1_threshold(y_true: np.ndarray, probabilities: np.ndarray) -> tuple[float, float]:
    """Select a decision threshold on validation data only."""
    candidates = np.unique(np.concatenate(([0.0, 0.5, 1.0], probabilities)))
    best_threshold = 0.5
    best_f1 = -1.0
    for threshold in candidates:
        predicted = probabilities >= threshold
        tp = int(np.sum(predicted & (y_true == 1)))
        fp = int(np.sum(predicted & (y_true == 0)))
        fn = int(np.sum((~predicted) & (y_true == 1)))
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        if f1 > best_f1:
            best_f1, best_threshold = f1, float(threshold)
    return best_threshold, float(best_f1)


def threshold_metrics(y_true: np.ndarray, probabilities: np.ndarray, threshold: float) -> dict[str, float]:
    predicted = probabilities >= threshold
    tp = int(np.sum(predicted & (y_true == 1)))
    fp = int(np.sum(predicted & (y_true == 0)))
    fn = int(np.sum((~predicted) & (y_true == 1)))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"test_precision": float(precision), "test_recall": float(recall), "test_f1": float(f1)}


def weighted_baseline(frame: pd.DataFrame) -> np.ndarray:
    cvss = frame["cvss_score"].fillna(0).to_numpy() / 10.0
    epss = frame["epss_score"].fillna(0).to_numpy()
    kev = frame["in_kev_at_prediction"].fillna(0).to_numpy()
    asset = (frame["asset_criticality"].fillna(1).to_numpy() - 1) / 4.0
    return 0.35 * cvss + 0.25 * epss + 0.25 * kev + 0.15 * asset


def ranking_scores(frame: pd.DataFrame) -> dict[str, np.ndarray]:
    cvss = frame["cvss_score"].fillna(0).to_numpy() / 10.0
    epss = frame["epss_score"].fillna(0).to_numpy()
    kev = frame["in_kev_at_prediction"].fillna(0).to_numpy()
    return {
        "cvss_only": cvss,
        "epss_only": epss,
        "kev_then_cvss": kev * 2.0 + cvss,
        "weighted_rule_baseline": weighted_baseline(frame),
    }


def ranking_metrics(y_true: np.ndarray, scores: np.ndarray, k: int) -> dict[str, float]:
    order = np.argsort(-scores, kind="mergesort")
    selected = order[:k]
    positives = int(np.sum(y_true))
    hits = int(np.sum(y_true[selected]))
    return {
        "precision_at_k": float(hits / k),
        "recall_at_k": float(hits / positives) if positives else 0.0,
    }


def bootstrap_ap_ci(
    y_true: np.ndarray,
    scores: np.ndarray,
    seed: int,
    iterations: int,
    groups: np.ndarray | None = None,
) -> dict[str, float | int | str | None]:
    """Estimate an AP interval by resampling prediction-date clusters.

    Resampling dates rather than individual rows better preserves dependence
    between observations made on the same prediction date.
    """
    rng = np.random.default_rng(seed)
    values: list[float] = []
    if groups is None:
        groups = np.arange(len(y_true))
    unique_groups = np.unique(groups)
    group_indices = {group: np.flatnonzero(groups == group) for group in unique_groups}
    for _ in range(iterations):
        sampled_groups = rng.choice(unique_groups, size=len(unique_groups), replace=True)
        indices = np.concatenate([group_indices[group] for group in sampled_groups])
        sample_y = y_true[indices]
        if np.unique(sample_y).size < 2:
            continue
        values.append(float(average_precision_score(sample_y, scores[indices])))
    if len(values) < max(30, iterations // 3):
        return {
            "lower_95": None,
            "upper_95": None,
            "valid_resamples": len(values),
            "method": "cluster_bootstrap_by_prediction_date",
        }
    lower, upper = np.quantile(values, [0.025, 0.975])
    return {
        "lower_95": float(lower),
        "upper_95": float(upper),
        "valid_resamples": len(values),
        "method": "cluster_bootstrap_by_prediction_date",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Chronological vulnerability-prioritization benchmark")
    parser.add_argument("dataset", type=Path)
    parser.add_argument("--output", type=Path, default=Path("artifacts"))
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--bootstrap-iterations", type=int, default=300)
    parser.add_argument("--data-classification", choices=["synthetic", "public", "internal", "unknown"], required=True)
    parser.add_argument("--source-description", required=True, help="Source, version and licence/provenance note")
    args = parser.parse_args()

    if args.bootstrap_iterations < 0:
        parser.error("--bootstrap-iterations must be zero or greater")
    frame = load_dataset(args.dataset)
    train, validation, test, date_ranges = chronological_split(frame)
    y_train = train[LABEL].astype(int).to_numpy()
    y_validation = validation[LABEL].astype(int).to_numpy()
    y_test = test[LABEL].astype(int).to_numpy()
    k = max(1, min(10, int(np.ceil(len(test) * 0.10))))

    model_specs = {
        "logistic_regression": FEATURES,
        "ablation_without_cvss": [feature for feature in FEATURES if feature != "cvss_score"],
        "ablation_without_epss": [feature for feature in FEATURES if feature != "epss_score"],
        "ablation_without_kev": [feature for feature in FEATURES if feature != "in_kev_at_prediction"],
        "ablation_without_asset_criticality": [feature for feature in FEATURES if feature != "asset_criticality"],
    }
    fitted_models: dict[str, Pipeline] = {}
    model_test_probabilities: dict[str, np.ndarray] = {}
    model_thresholds: dict[str, dict[str, float]] = {}
    for name, selected_features in model_specs.items():
        candidate_model = make_model(args.seed, selected_features)
        candidate_model.fit(train[selected_features], y_train)
        validation_probabilities = candidate_model.predict_proba(validation[selected_features])[:, 1]
        threshold, validation_f1 = select_f1_threshold(y_validation, validation_probabilities)
        test_probabilities = candidate_model.predict_proba(test[selected_features])[:, 1]
        fitted_models[name] = candidate_model
        model_test_probabilities[name] = test_probabilities
        model_thresholds[name] = {"threshold": threshold, "validation_f1": validation_f1}

    all_scores = ranking_scores(test)
    all_scores.update(model_test_probabilities)
    comparison: dict[str, Any] = {}
    for name, scores in all_scores.items():
        row: dict[str, Any] = {
            "average_precision": float(average_precision_score(y_test, scores)),
            "average_precision_bootstrap_95ci": bootstrap_ap_ci(
                y_test,
                scores,
                args.seed,
                args.bootstrap_iterations,
                groups=test[DATE].astype(str).to_numpy(),
            ) if args.bootstrap_iterations else None,
            **ranking_metrics(y_test, scores, k),
        }
        if name in model_test_probabilities:
            probabilities = model_test_probabilities[name]
            threshold_info = model_thresholds[name]
            row["roc_auc"] = float(roc_auc_score(y_test, probabilities))
            row["brier_score"] = float(brier_score_loss(y_test, probabilities))
            row["validation_selected_threshold"] = threshold_info["threshold"]
            row["validation_f1_at_selected_threshold"] = threshold_info["validation_f1"]
            row.update(threshold_metrics(y_test, probabilities, threshold_info["threshold"]))
            observed_fraction, mean_probability = calibration_curve(
                y_test,
                probabilities,
                n_bins=min(10, max(2, len(y_test) // 10)),
                strategy="quantile",
            )
            row["calibration_curve"] = {
                "fraction_of_positives": observed_fraction.astype(float).tolist(),
                "mean_predicted_probability": mean_probability.astype(float).tolist(),
            }
        comparison[name] = row

    args.output.mkdir(parents=True, exist_ok=True)
    model_path = args.output / "logistic_regression.joblib"
    joblib.dump(fitted_models["logistic_regression"], model_path)
    report = {
        "experiment": "chronological_vulnerability_prioritization_benchmark",
        "dataset": {
            "path": str(args.dataset),
            "sha256": sha256_file(args.dataset),
            "rows": int(len(frame)),
            "positive_rate": float(frame[LABEL].mean()),
            "epss_model_version_counts": frame["epss_model_version"].value_counts(dropna=False).sort_index().astype(int).to_dict(),
            "classification": args.data_classification,
            "source_description": args.source_description,
            "cve_id_unique_when_provided": True,
        },
        "split": {
            "method": "chronological_unique_date_60_20_20_with_30d_label_purge",
            "rows": {"train": len(train), "validation": len(validation), "test": len(test)},
            "dates": date_ranges,
        },
        "features": FEATURES,
        "target": LABEL,
        "label_governance": {
            "window_days": 30,
            "label_window_end_required": True,
            "negative_requires_full_window_coverage": True,
            "positive_requires_evidence_date": True,
            "label_sources": sorted(frame[LABEL_SOURCE].unique().tolist()),
        },
        "feature_as_of_governance": {
            "required_observation_timestamps": FEATURE_OBSERVATION_COLUMNS,
            "all_non_null_features_have_observation_timestamps": True,
            "all_feature_timestamps_at_or_before_prediction_date": True,
            "cvss_version_required_when_cvss_present": True,
            "epss_model_version_required_when_epss_present": True,
        },
        "ablation_design": {name: {"excluded_feature": name.removeprefix("ablation_without_")} for name in model_specs if name.startswith("ablation_")},
        "seed": args.seed,
        "software_versions": {"python": platform.python_version(), "pandas": pd.__version__, "numpy": np.__version__, "scikit_learn": sklearn.__version__, "joblib": joblib.__version__},
        "partition_class_counts": {name: part[LABEL].value_counts().sort_index().astype(int).to_dict() for name, part in (("train", train), ("validation", validation), ("test", test))},
        "top_k": k,
        "comparison": comparison,
        "model_artifact": str(model_path),
        "limitations": [
            "The evaluation is only as valid as the temporal availability and provenance of its features and labels.",
            "Synthetic data is suitable only for pipeline verification, not scientific claims.",
            "A temporal split does not by itself eliminate all confounding, duplicate-entity or source-coverage bias.",
            "The weighted score is a heuristic ranking baseline, not a probability of compromise.",
        ],
    }
    report_path = args.output / "metrics.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"metrics_file": str(report_path), "dataset_sha256": report["dataset"]["sha256"], "split": report["split"], "comparison": comparison}, indent=2))


if __name__ == "__main__":
    main()
