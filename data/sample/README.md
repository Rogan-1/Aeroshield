# AeroShield Sample Dataset

`aeroshield_sample_synthetic.csv` is a **synynthetic, labelled demo dataset**. It is not real flight data and does not describe real aviation incidents.

- Generated locally by `scripts/generate_sample_dataset.py` (seed 42, fixed demo start time 2026-01-01T00:00:00Z).
- Contains normal tracks plus labelled simulated anomalies: spoofing-like position jumps, replay-like repetition, injection-like erratic track, data-interruption gaps, and modification-like altitude/heading inconsistencies.
- Columns include `is_simulated_attack` and `simulated_attack_type` so evaluation metrics can be computed on this file and clearly identified as synthetic results.
- Upload it from **ADS-B Data**, or import it with:

```powershell
python manage.py run_pipeline --file data/sample/aeroshield_sample_synthetic.csv --name "AeroShield sample synthetic" --source "Generated locally by scripts/generate_sample_dataset.py (synthetic)" --kind simulated --synthetic-labels --evaluate
```

Regenerate the sample with:

```powershell
python scripts/generate_sample_dataset.py
```
