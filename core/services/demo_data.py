from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

from django.conf import settings
from django.utils import timezone as djtz

from core.models import DatasetSource


def _base_track(icao: str, callsign: str, start: datetime, n: int, lat0: float, lon0: float, alt0: float, speed: float, heading: float):
    rows = []
    lat, lon, alt = lat0, lon0, alt0
    for i in range(n):
        t = start + timedelta(seconds=30 * i)
        # small normal movement
        lat += (speed * 0.000008) * (1 if heading < 180 else -0.5) + random.uniform(-0.0005, 0.0005)
        lon += (speed * 0.00001) * (1 if 45 < heading < 225 else -0.7) + random.uniform(-0.0005, 0.0005)
        alt += random.uniform(-30, 30)
        rows.append({
            "timestamp": t.isoformat(),
            "icao24": icao,
            "callsign": callsign,
            "latitude": round(lat, 6),
            "longitude": round(lon, 6),
            "baro_altitude": round(max(1000, alt), 1),
            "geo_altitude": round(max(1000, alt + 50), 1),
            "velocity": round(speed + random.uniform(-5, 5), 2),
            "heading": round((heading + random.uniform(-3, 3)) % 360, 2),
            "vertical_rate": round(random.uniform(-2, 2), 2),
            "on_ground": False,
            "squawk": "1200",
            "source": "synthetic-demo",
            "is_simulated_attack": False,
            "simulated_attack_type": "",
        })
    return rows


def build_demo_dataframe(*, seed: int = 42, start: datetime | None = None):
    """Build the synthetic demo ADS-B dataframe without touching the database."""
    import pandas as pd

    random.seed(seed)
    if start is None:
        start = datetime.now(timezone.utc) - timedelta(hours=2)
    rows = []
    # Normal flights
    rows += _base_track("a1b2c3", "AER101", start, 60, 10.0, 76.0, 9000, 220, 90)
    rows += _base_track("b2c3d4", "AER202", start + timedelta(minutes=5), 60, 10.5, 76.3, 8500, 210, 120)
    rows += _base_track("c3d4e5", "AER303", start + timedelta(minutes=10), 60, 9.8, 75.8, 9500, 230, 70)

    # Spoofing-like: implausible jump
    spoof = _base_track("d4e5f6", "AER404", start + timedelta(minutes=15), 50, 11.0, 77.0, 8000, 200, 60)
    for i in range(20, 28):
        spoof[i]["latitude"] = round(spoof[i]["latitude"] + 1.2, 6)  # sudden jump
        spoof[i]["longitude"] = round(spoof[i]["longitude"] + 1.2, 6)
        spoof[i]["velocity"] = 680
        spoof[i]["heading"] = 300
        spoof[i]["is_simulated_attack"] = True
        spoof[i]["simulated_attack_type"] = "spoofing"
    rows += spoof

    # Replay-like: repeated positions/timestamps pattern
    replay = _base_track("e5f607", "AER505", start + timedelta(minutes=20), 50, 12.0, 78.0, 7000, 190, 45)
    for i in range(15, 25):
        replay[i]["latitude"] = replay[14]["latitude"]
        replay[i]["longitude"] = replay[14]["longitude"]
        replay[i]["timestamp"] = (datetime.fromisoformat(replay[14]["timestamp"]) + timedelta(seconds=1*i)).isoformat()
        replay[i]["velocity"] = replay[14]["velocity"]
        replay[i]["heading"] = replay[14]["heading"]
        replay[i]["is_simulated_attack"] = True
        replay[i]["simulated_attack_type"] = "replay"
    rows += replay

    # Injection-like: impossible new track appears with erratic movement
    inj = _base_track("f60718", "GHOST1", start + timedelta(minutes=30), 40, 13.0, 79.0, 5000, 150, 30)
    for i in range(5, 20):
        inj[i]["latitude"] = round(inj[i]["latitude"] + (0.3 if i % 2 == 0 else -0.4), 6)
        inj[i]["longitude"] = round(inj[i]["longitude"] + (0.4 if i % 2 == 0 else -0.3), 6)
        inj[i]["baro_altitude"] = 12000 if i % 2 == 0 else 3000
        inj[i]["velocity"] = 50 if i % 2 == 0 else 450
        inj[i]["is_simulated_attack"] = True
        inj[i]["simulated_attack_type"] = "injection"
    rows += inj

    # Data interruption: time gaps
    gap = _base_track("112233", "AER606", start + timedelta(minutes=25), 50, 9.5, 75.5, 8800, 215, 100)
    # create a big gap by pushing timestamps after index 20
    base_t = datetime.fromisoformat(gap[20]["timestamp"])
    for i in range(21, len(gap)):
        gap[i]["timestamp"] = (base_t + timedelta(minutes=10) + timedelta(seconds=30*(i-21))).isoformat()
        if i in (21, 22):
            gap[i]["is_simulated_attack"] = True
            gap[i]["simulated_attack_type"] = "data_interruption"
    rows += gap

    # Modification-like: sudden altitude/heading changes
    mod = _base_track("223344", "AER707", start + timedelta(minutes=35), 50, 10.2, 76.6, 9000, 205, 110)
    for i in range(18, 26):
        mod[i]["baro_altitude"] = 2000 if i % 2 == 0 else 14000
        mod[i]["heading"] = 10 if i % 2 == 0 else 270
        mod[i]["is_simulated_attack"] = True
        mod[i]["simulated_attack_type"] = "modification"
    rows += mod

    return pd.DataFrame(rows)


def generate_demo_dataset(*, actor=None) -> DatasetSource:
    """Generate, persist, and import the synthetic demo dataset."""
    from core.services.pipeline import import_dataset

    df = build_demo_dataframe()
    out_dir = Path(settings.AEROSHIELD_DATA_DIR) / "generated"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"demo_adsb_{djtz.now().strftime('%Y%m%d%H%M%S')}.csv"
    df.to_csv(out_path, index=False)

    ds, result = import_dataset(
        file_path=str(out_path),
        name="AEROSHIELD Demo Synthetic ADS-B Dataset",
        original_source="Generated locally by AeroShield demo_data.py (synthetic). No real aircraft or live infrastructure involved.",
        kind="simulated",
        description=(
            "Synthetic ADS-B-like surveillance records for offline demonstration. "
            "Includes normal tracks and labelled simulated anomalies (spoofing-like jump, replay-like repetition, "
            "injection-like erratic track, data interruption gap, modification-like field inconsistency). "
            "These are NOT real aviation incidents."
        ),
        attack_labels_synthetic=True,
        attack_labels_original=False,
        license_notes="Generated synthetic data; safe for local demo/testing.",
        actor=actor,
    )
    if ds is None:
        raise ValueError(result.get("error"))
    return ds
