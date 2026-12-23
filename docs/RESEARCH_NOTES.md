# Research Notes and Design Decisions

## Primary Foundation

The project prompt identifies OCREN (Yue, Shi, Gao, Wu; *Expert Systems with Applications* 304, 130781, 2026; DOI `10.1016/j.eswa.2025.130781`) as the primary conceptual foundation. AeroShield follows the broad defensive workflow—ADS-B validation/context checking, anomaly detection, and trajectory reconstruction for analyst comparison—without claiming to reproduce OCR-ELM or the paper's NARX implementation.

OCREN's published figures (98.6% average detection accuracy, 1.69% false-positive rate, 0.93% false-negative rate, 0.9895 recovery SSIM) belong to that publication. They are not reported as AeroShield results anywhere in the application.

## Supporting Threat Themes

The design accounts for defensive concerns raised in the supplied literature framing:

- unauthenticated ADS-B broadcasts and availability/integrity risks;
- spoofing, replay, injection, and message-modification indicators;
- missing-message/data-interruption patterns that must be distinguished from receiver/coverage problems;
- input-validation weaknesses in aviation data interfaces;
- the need for corroboration, explainability, and human-reviewed incident handling.

These are treated as hypotheses/leads for investigation, not automatic conclusions.

## Why Isolation Forest Is the Baseline

AeroShield needs a CPU-light, offline baseline that can learn normal behaviour from unlabelled recorded observations. Isolation Forest fits that role. Evidence rules then map feature deviations to cautious labels such as “Possible Spoofing” rather than confirmed attack classes.

A supervised Random Forest is also implemented (`train_supervised.py`) for datasets with trustworthy recorded labels. Its scaffolded hold-out is stratified random within the same dataset; because observations from one aircraft can appear on both sides, that estimate is not leakage-free evidence of real-world generalisation.

## Severity Design

Severity is independent of the predicted class. It combines deviation magnitude, anomaly score, persistence, trajectory inconsistency, corroborating evidence, and operational-context impact. The weights are documented engineering assumptions, not aviation safety standards. Missing/unreliable evidence reduces confidence rather than increasing severity. Level 5 additionally requires corroboration and confidence.

## Trajectory Recovery Boundary

Recovery is a simplified NARX-inspired lag-feature MLP regressor. It stores original and reconstructed values separately, marks the method clearly, records a heuristic confidence, and never overwrites surveillance observations. Reconstructed points are comparison aids only.

## Research Gap Addressed

Many detectors output a score without investigation context. AeroShield's contribution in this prototype is the integrated workflow: detection evidence, cautious threat classification, severity reasoning, defensive recommendations, dashboard review, incident audit history, and reproducible evaluation on labelled demo data. No claim of wholesale novelty is made without a systematic literature comparison.
