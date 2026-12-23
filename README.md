# AEROSHIELD

**AI-Powered Aviation Cybersecurity Monitoring and Intelligent ADS-B Anomaly Detection System for Air Traffic Control (Prototype)**

AeroShield is a lightweight, research-oriented Django prototype that ingests ADS-B surveillance data, validates and extracts movement/temporal features, detects anomalous behavior with an AI baseline model, classifies suspicious patterns, computes an evidence-based severity score, generates explainable alerts, and supports human incident investigation.

> **Safety / scope notice**
> - Decision-support prototype only. Outputs are anomaly indicators/leads, **not confirmed attacks**.
> - No connection to operational ATC systems.
> - No automatic aircraft route changes, no operational commands, no interference with aviation equipment.
> - No active attacks against real aircraft/receivers/live infrastructure.
> - Simulated datasets are labeled as simulated. Original observations are never overwritten by recovery.

## Workflow

`ADS-B DATA -> DATA VALIDATION -> FEATURE EXTRACTION -> NORMAL BEHAVIOUR ANALYSIS -> AI ANOMALY DETECTION -> THREAT CLASSIFICATION -> SEVERITY ASSESSMENT -> EXPLAINABLE ALERT -> DASHBOARD -> HUMAN INVESTIGATION -> INCIDENT REPORT`

## Implemented Modules

- **Data ingestion/validation** (`src/aeroshield/ingest.py`): CSV/JSON (and Parquet-capable loader), schema/column mapping, timestamp/coordinate/range checks, duplicate detection, quality flags (`ok/duplicate/invalid/implausible`). Invalid rows are flagged, not treated as attacks.
- **Feature extraction** (`src/aeroshield/features.py`): delta time, haversine distance, implied speed, speed delta, acceleration, heading/altitude change, gap/jump/speed/altitude/heading anomaly indicators.
- **AI detection** (`src/aeroshield/detection.py`): Isolation Forest baseline (unsupervised normal-behavior model), optional supervised RF class, model artifact save/load (joblib). Anomaly score is an indicator (not calibrated attack probability).
- **Threat classification** (`src/aeroshield/detection.py`): evidence-based labels: Normal, Suspicious Behaviour, Possible Spoofing, Possible Replay, Possible Injection, Possible Modification, Possible Data Interruption, Unclassified Anomaly.
- **Severity engine** (`src/aeroshield/severity.py`): independent 0–100 score and levels 0-5 (Normal/Informational/Low/Medium/High/Critical). Weights are documented engineering assumptions. Missing/unreliable data lowers confidence and does not inflate severity. Critical requires corroboration + confidence.
- **Explainability/recommendations** (`src/aeroshield/detection.py`, `src/aeroshield/recommendations.py`): evidence, reason, uncertainty, defensive recommendations; separates AeroShield controls from external/operator measures.
- **Trajectory recovery prototype** (`core/views.py` + `RecoveryRecord`): simplified NARX-inspired lag-based MLP regressor for comparison only. Stores original + reconstructed values; never applies/overwrites originals.
- **Dashboard** (Django templates + Chart.js + Leaflet): overview, aircraft monitoring, data management, anomaly detection, threat intelligence, severity analysis, alerts, incidents, recovery, analytics, reports, settings.
- **Audit/incident management**: alert status updates, incident creation, notes, status transitions, audit logs, CSV/PDF report export.

## Research Foundation (as provided)

Primary conceptual foundation: **OCREN** (Yue, Shi, Gao, Wu), *Expert Systems with Applications*, 304, 130781, 2026, DOI: 10.1016/j.eswa.2025.130781. AeroShield is inspired by its ADS-B validation/context, anomaly-detection, and trajectory-recovery concepts, but **does not reproduce OCREN's OCR-ELM/NARX implementation or published results**. Published OCREN metrics (98.6% accuracy, 1.69% FPR, 0.93% FNR, 0.9895 SSIM) are cited only as the paper's reported results and are **not** AeroShield results.

Supporting literature themes (per project prompt): ADS-B 1090ES/UAT insecurity and availability risks, GDL-90 fuzzing/input-validation weaknesses, UAV ADS-B cybersecurity countermeasures, and AI anomaly-detection concepts from aerospace security research. These inform defensive design; no offensive use.

## Tech Stack

- Python 3.12, Django 6.x
- SQLite by default (offline/lightweight); MySQL configurable via environment variables
- pandas, NumPy, scikit-learn, joblib
- Chart.js, Leaflet (OpenStreetMap tiles optional; app works offline except map tiles)

## Setup (Windows / PowerShell)

```powershell
cd "C:\Users\Rogan G\OneDrive\Desktop\Project"
python -m pip install -r requirements.txt
python manage.py migrate
python manage.py seed_demo
python manage.py runserver
```

Open `http://127.0.0.1:8000/`.

Demo login (created by `seed_demo`): **`admin` / `AeroShield@123`**

## Manual Demo Flow

1. Sign in.
2. Go to **ADS-B Data**.
3. Click **Generate Synthetic Demo Dataset** (or upload `data/sample/aeroshield_sample_synthetic.csv`).
4. Click **Run Pipeline** for the dataset.
5. Review **Overview**, **Anomaly Detection**, **Threat Intelligence**, **Severity Analysis**, **Security Alerts**.
6. Open an alert, create an incident, add notes/change status.
7. Export incident report (CSV/PDF) from Incident/Reports.
8. Optionally run **Trajectory Recovery** for an aircraft (prototype comparison only).

## MySQL Configuration (optional)

```powershell
$env:AEROSHIELD_DB_ENGINE="mysql"
$env:AEROSHIELD_DB_NAME="aeroshield"
$env:AEROSHIELD_DB_USER="aeroshield"
$env:AEROSHIELD_DB_PASSWORD="..."
$env:AEROSHIELD_DB_HOST="127.0.0.1"
$env:AEROSHIELD_DB_PORT="3306"
python -m pip install mysqlclient
python manage.py migrate
```

## Tests

```powershell
python manage.py test tests -v 1
```

## Evaluation / CLI

For labeled datasets (synthetic labels are explicitly marked in dataset metadata), the Anomaly Detection page shows computed metrics (accuracy, precision, recall, F1, FPR, FNR, confusion matrix). Metrics are computed on the selected dataset labels and are **not** comparable to OCREN published results.

```powershell
# Import + full pipeline (features -> train-if-needed -> detect -> optional evaluate)
python manage.py run_pipeline --file data/sample/aeroshield_sample_synthetic.csv --name "AeroShield sample synthetic" --source "Generated locally by scripts/generate_sample_dataset.py (synthetic)" --kind simulated --synthetic-labels --evaluate

# Re-run pipeline for an existing dataset (force fresh model retrain)
python manage.py run_pipeline --latest --force-train --evaluate

# Evaluate an existing labeled dataset against the active model
python manage.py evaluate_dataset --latest-labeled

# Train optional supervised Random Forest on trusted labeled data (see docs/RESEARCH_NOTES.md)
python manage.py train_supervised --dataset-id <ID>

# Export an incident report
python manage.py export_incident_report --incident-id <INC-ID> --format csv
```

## Project Layout

```text
aeroshield_config/      Django config
accounts/               Auth URLs
core/                   Django app (models/views/urls/templates/services)
src/aeroshield/         Reusable AI/data modules (ingest/features/detection/severity/recommendations)
data/sample/            Sample synthetic CSV
models/                 Saved model artifacts
tests/                  Automated tests
templates/, static/     UI
docs/                   Architecture/limitations notes
```

## Limitations

- Baseline ML model is Isolation Forest + rule-based evidence (not OCR-ELM). Recovery is a simplified NARX-inspired MLP prototype (not paper-exact NARX).
- Demo metrics are from local synthetic labeled data, not real-world ATC operations.
- Severity weights are initial engineering assumptions; require validation/tuning with held-out data and domain review.
- No real-time receiver/feed integration, no raw radar processing, no operational ATC integration.
- Map tiles require internet (OpenStreetMap). Core workflow works offline.
- PDF export uses ReportLab if installed; otherwise falls back to printable HTML.
