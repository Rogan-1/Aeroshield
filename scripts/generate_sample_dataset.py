#!/usr/bin/env python
"""Generate the reproducible synthetic sample CSV under data/sample/.

This script does not import into the database and does not contact any live
service. It writes labelled, simulated ADS-B-like records for upload/demo.
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = BASE_DIR / "src"
for path in (BASE_DIR, SRC_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "aeroshield_config.settings")

import django  # noqa: E402

django.setup()

from core.services.demo_data import build_demo_dataframe  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate AeroShield synthetic sample ADS-B CSV")
    parser.add_argument(
        "--output",
        default=str(BASE_DIR / "data" / "sample" / "aeroshield_sample_synthetic.csv"),
        help="Output CSV path",
    )
    parser.add_argument("--seed", type=int, default=42, help="Random seed (default: 42)")
    args = parser.parse_args()

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    start = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
    df = build_demo_dataframe(seed=args.seed, start=start)
    df.to_csv(out_path, index=False)
    print(f"Wrote {len(df)} simulated observations to {out_path}")
    print("These records are synthetic demo data, not real aviation incidents.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
