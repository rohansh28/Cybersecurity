"""Explainable heuristic priority score; not a malware probability."""
def calculate_score(change_severity: float, behavioural_novelty: float,
                    exposure: float, reachability: float,
                    weights: dict | None = None) -> dict:
    weights = weights or {"change": 0.35, "novelty": 0.20, "exposure": 0.15, "reachability": 0.30}
    total = sum(weights.values())
    if total <= 0:
        raise ValueError("At least one positive score weight is required.")
    weights = {k: v / total for k, v in weights.items()}
    components = {
        "change": max(0.0, min(1.0, change_severity)),
        "novelty": max(0.0, min(1.0, behavioural_novelty)),
        "exposure": max(0.0, min(1.0, exposure)),
        "reachability": max(0.0, min(1.0, reachability)),
    }
    contributions = {k: components[k] * weights[k] for k in components}
    score = round(100 * sum(contributions.values()), 1)
    if score >= 70:
        label = "High review priority"
    elif score >= 40:
        label = "Medium review priority"
    else:
        label = "Lower review priority"
    return {
        "score": score,
        "label": label,
        "components": components,
        "weights": weights,
        "contributions": {k: round(v * 100, 1) for k, v in contributions.items()},
        "disclaimer": "Heuristic triage score only; it is not a probability of maliciousness.",
    }
