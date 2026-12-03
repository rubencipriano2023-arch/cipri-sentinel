from app.services.scoring import calculate_risk

def test_risk_is_bounded():
    score, level, rationale = calculate_risk(10, 1, True, 5)
    assert score == 100
    assert level == "critical"
    assert "Weighted baseline" in rationale

def test_kev_increases_risk():
    without_kev = calculate_risk(7.5, 0.4, False, 3)[0]
    with_kev = calculate_risk(7.5, 0.4, True, 3)[0]
    assert with_kev > without_kev

def test_missing_scores_are_handled():
    score, level, _ = calculate_risk(None, None, False, 1)
    assert score == 0
    assert level == "unknown"

def test_missing_intelligence_is_not_misclassified_as_low():
    score, level, rationale = calculate_risk(None, None, False, 5)
    assert score == 0
    assert level == "unknown"
    assert "Insufficient" in rationale
