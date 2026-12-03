"""Transparent baseline scoring model; not a validated ML prediction."""

def calculate_risk(cvss: float | None, epss: float | None, in_kev: bool, criticality: int) -> tuple[float, str, str]:
    if cvss is None and epss is None and not in_kev:
        return 0.0, "unknown", "Insufficient vulnerability intelligence to estimate a priority score"

    cvss_component = (cvss or 0.0) / 10.0
    epss_component = epss if epss is not None else 0.0
    asset_component = (criticality - 1) / 4.0
    exploitation_component = 1.0 if in_kev else 0.0
    # Explicit weighted baseline to compare against learned models in experiments.
    score = 100 * (0.35 * cvss_component + 0.25 * epss_component + 0.25 * exploitation_component + 0.15 * asset_component)
    score = round(min(100.0, max(0.0, score)), 2)
    level = "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low"
    factors = []
    if in_kev: factors.append("listed in CISA KEV")
    if epss is not None: factors.append(f"EPSS={epss:.3f}")
    if cvss is not None: factors.append(f"CVSS={cvss:.1f}")
    factors.append(f"asset criticality={criticality}/5")
    return score, level, "Weighted baseline: " + "; ".join(factors)
