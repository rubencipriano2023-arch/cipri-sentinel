"""Generate deterministic synthetic rows to smoke-test the ML pipeline only."""
from pathlib import Path
import numpy as np
import pandas as pd

SEED = 20261203
ROWS = 300


def main() -> None:
    rng = np.random.default_rng(SEED)
    dates = pd.date_range("2023-01-01", periods=ROWS, freq="3D", tz="UTC")
    cvss = np.clip(rng.normal(6.7, 1.8, ROWS), 0.1, 10)
    epss = np.clip(rng.beta(1.5, 5.0, ROWS), 0.001, 0.999)
    asset = rng.integers(1, 6, ROWS)
    kev = rng.binomial(1, 0.08, ROWS)
    # Synthetic label mechanism: a fabricated relation, not a model of real CVE behaviour.
    logit = -4.1 + 0.22 * cvss + 2.8 * epss + 0.28 * asset + 1.1 * kev
    probability = 1 / (1 + np.exp(-logit))
    target = rng.binomial(1, probability)
    evidence_offsets = rng.integers(1, 31, ROWS)
    evidence_dates = [
        (dates[i] + pd.Timedelta(days=int(evidence_offsets[i]))).strftime("%Y-%m-%dT%H:%M:%SZ") if target[i] == 1 else ""
        for i in range(ROWS)
    ]
    frame = pd.DataFrame({
        "record_id": [f"SYNTH-{i+1:04d}" for i in range(ROWS)],
        "prediction_date": dates.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "label_window_end": (dates + pd.Timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "label_evidence_date": evidence_dates,
        "label_source": "synthetic_label_generator_v1",
        "cvss_score": np.round(cvss, 1),
        "cvss_version_at_prediction": "synthetic-v1",
        "cvss_observed_at": dates.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "epss_score": np.round(epss, 4),
        "epss_model_version": "synthetic-generator-v1",
        "epss_observed_at": dates.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "asset_criticality": asset,
        "asset_assessed_at": dates.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "in_kev_at_prediction": kev,
        "kev_snapshot_date": dates.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "exploited_within_30d": target,
    })
    destination = Path(__file__).parent / "datasets" / "synthetic_temporal_demo.csv"
    destination.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(destination, index=False)
    print(f"Generated {len(frame)} synthetic rows at {destination}")
    print(f"Positive label rate: {frame['exploited_within_30d'].mean():.3f}")


if __name__ == "__main__":
    main()
