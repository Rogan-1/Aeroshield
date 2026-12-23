# AeroShield Notes

## Architecture

1. **Data Input**: CSV/JSON dataset upload or local synthetic demo generator (`core/services/demo_data.py`).
2. **Validation**: `src/aeroshield/ingest.py` normalizes columns, coerces timestamps, validates coordinates/fields, flags duplicates/implausible values.
3. **Feature Engineering**: `src/aeroshield/features.py` computes per-aircraft kinematic/temporal features and anomaly indicators.
4. **Detection**: `src/aeroshield/detection.py` trains/loads Isolation Forest on baseline observations and scores new observations.
5. **Classification**: rule-assisted evidence mapping to defensive labels (possible spoofing/replay/injection/modification/data interruption/suspicious).
6. **Severity**: `src/aeroshield/severity.py` computes normalized 0-100 score + level with confidence/uncertainty.
7. **Explanation & Recommendations**: evidence + natural-language explanation + defensive actions (`recommendations.py`).
8. **Dashboard/Investigation**: Django views/templates show DB-backed stats, map/tracks, alerts, incidents, reports.
9. **Recovery (prototype)**: lag-based MLP regressor predicts comparison points; originals preserved.

## Data Provenance

Every `DatasetSource` stores name, source, kind (real/simulated/mixed), description, field description, processing history, and label provenance flags. Demo data is synthetic and labeled as simulated.

## Security Controls in App

- Django auth + login required views.
- CSRF protection, session settings, password hashing/validators.
- Upload extension/size validation.
- ORM-based DB access (parameterized queries).
- Audit logs for imports, pipeline runs, status changes, exports.
- No secrets in frontend.

## Evaluation Notes

- Use chronological/holdout evaluation where possible.
- Prevent leakage across related flight trajectories for real experiments.
- Report measured metrics only; do not present as OCREN-equivalent.
- Distinguish data-quality errors from security anomalies.
