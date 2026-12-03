import sys
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from audit_research_dataset import build_audit
from test_evaluate_prioritization import make_frame


def test_audit_reports_hash_and_label_governance(tmp_path):
    dataset = tmp_path / "research.csv"
    make_frame().to_csv(dataset, index=False)
    report = build_audit(dataset)
    assert report["status"] == "valid"
    assert len(report["sha256"]) == 64
    assert report["label_governance_checks"]["negative_rows_have_30_day_coverage"] is True
    assert report["rows"] == 30


def test_audit_rejects_censored_negative_rows(tmp_path):
    frame = make_frame()
    frame.loc[0, "exploited_within_30d"] = 0
    frame.loc[0, "label_evidence_date"] = pd.NaT
    frame.loc[0, "label_window_end"] = frame.loc[0, "prediction_date"] + pd.Timedelta(days=2)
    dataset = tmp_path / "censored.csv"
    frame.to_csv(dataset, index=False)
    with pytest.raises(ValueError, match="30 days of documented observation coverage"):
        build_audit(dataset)
