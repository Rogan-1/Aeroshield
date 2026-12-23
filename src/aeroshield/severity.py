from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Dict, List, Optional
import math

# Severity levels are research-oriented risk tiers, not certified aviation safety classifications.
SEVERITY_LEVELS = {
    0: "NORMAL",
    1: "INFORMATIONAL",
    2: "LOW",
    3: "MEDIUM",
    4: "HIGH",
    5: "CRITICAL",
}

# Initial engineering weights (documented assumption). Must be validated with held-out data/expert review.
DEFAULT_WEIGHTS = {
    "deviation_magnitude": 0.25,
    "anomaly_score": 0.20,
    "persistence": 0.15,
    "trajectory_inconsistency": 0.15,
    "corroborating_evidence": 0.15,
    "operational_context_impact": 0.10,
}


def clamp01(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


@dataclass
class SeverityResult:
    severity_level: int
    severity_label: str
    severity_score: float
    main_reason: str
    supporting_factors: Dict[str, float]
    confidence: float
    uncertainty: str
    recommended_action: str

    def to_dict(self) -> Dict:
        return asdict(self)


def score_to_level(score: float, *, corroborated: bool, confidence: float) -> int:
    # Critical requires strong corroboration and confidence; never triggered by a single weak signal.
    if score >= 85 and corroborated and confidence >= 0.70:
        return 5
    if score >= 70:
        return 4
    if score >= 50:
        return 3
    if score >= 30:
        return 2
    if score >= 10:
        return 1
    return 0


def assess_severity(
    *,
    deviation_magnitude: float,
    anomaly_score: float,
    persistence_observations: int,
    trajectory_inconsistency: float,
    corroborating_evidence_count: int,
    expected_evidence_count: int = 4,
    operational_context_impact: float = 0.0,
    data_quality_reliability: float = 1.0,
    prediction_confidence: float = 0.5,
    has_correlated_context: bool = False,
    weights: Optional[Dict[str, float]] = None,
) -> SeverityResult:
    """Compute a 0-100 severity score from normalized components.

    All numeric inputs except counts are expected in [0, 1]. Counts are normalized internally.
    Missing/unreliable data lowers confidence; it does NOT increase severity.
    """
    w = weights or DEFAULT_WEIGHTS
    deviation_magnitude = clamp01(deviation_magnitude)
    anomaly_score = clamp01(anomaly_score)
    trajectory_inconsistency = clamp01(trajectory_inconsistency)
    operational_context_impact = clamp01(operational_context_impact)
    data_quality_reliability = clamp01(data_quality_reliability)
    prediction_confidence = clamp01(prediction_confidence)

    # Persistence is normalized; single observation => low persistence.
    persistence = clamp01((max(0, persistence_observations) - 1) / 5.0)
    evidence_ratio = clamp01(corroborating_evidence_count / max(1, expected_evidence_count))

    components = {
        "deviation_magnitude": deviation_magnitude,
        "anomaly_score": anomaly_score,
        "persistence": persistence,
        "trajectory_inconsistency": trajectory_inconsistency,
        "corroborating_evidence": evidence_ratio,
        "operational_context_impact": operational_context_impact,
    }

    raw = sum(components[k] * w[k] for k in w) * 100.0
    # Data quality/reliability attenuates score (uncertain data should not inflate severity).
    reliability_factor = 0.75 + 0.25 * data_quality_reliability
    score = round(max(0.0, min(100.0, raw * reliability_factor)), 2)

    corroborated = corroborating_evidence_count >= 2 and persistence_observations >= 2
    if has_correlated_context and corroborating_evidence_count >= 2:
        corroborated = True
    level = score_to_level(score, corroborated=corroborated, confidence=prediction_confidence)
    label = SEVERITY_LEVELS[level]

    # Human-readable reason based on dominant factors.
    ranked = sorted(components.items(), key=lambda kv: kv[1], reverse=True)
    top = [name for name, val in ranked if val >= 0.35][:3]
    reason_map = {
        "deviation_magnitude": "observed behaviour deviates significantly from the established baseline",
        "anomaly_score": "the detection model assigned a high anomaly score",
        "persistence": "abnormal behaviour persisted across multiple observations",
        "trajectory_inconsistency": "trajectory movement was inconsistent with expected aircraft dynamics",
        "corroborating_evidence": "multiple independent indicators corroborate the anomaly",
        "operational_context_impact": "the anomaly may affect surveillance continuity or context integrity",
    }
    reasons = [reason_map[t] for t in top] or ["minor deviation observed with limited evidence"]
    main_reason = "; ".join(reasons[:2]).capitalize() + "."

    confidence = round(clamp01((prediction_confidence * 0.6) + (data_quality_reliability * 0.4)), 3)
    if confidence >= 0.75:
        uncertainty = "Low uncertainty: evidence and data quality are sufficient for analyst review."
    elif confidence >= 0.45:
        uncertainty = "Moderate uncertainty: some evidence is present but corroboration/data quality is limited."
    else:
        uncertainty = "High uncertainty: data quality or corroboration is limited; treat as a lead, not confirmation."

    actions = {
        0: "No action required. Continue routine monitoring.",
        1: "Log for awareness and monitor for recurrence.",
        2: "Monitor the track and compare with adjacent observations.",
        3: "Open an investigation and review evidence, timestamps, and context.",
        4: "Prioritize analyst investigation; cross-check with independent surveillance/context where available.",
        5: "Escalate for immediate human review; preserve evidence and cross-check independent sources before any operational conclusion.",
    }

    return SeverityResult(
        severity_level=level,
        severity_label=label,
        severity_score=score,
        main_reason=main_reason,
        supporting_factors={k: round(v, 4) for k, v in components.items()},
        confidence=confidence,
        uncertainty=uncertainty,
        recommended_action=actions[level],
    )
