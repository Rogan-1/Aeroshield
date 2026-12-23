from __future__ import annotations

import math
from typing import Dict, List, Optional, Tuple
import numpy as np
import pandas as pd

# WGS84-ish mean Earth radius
EARTH_R_M = 6371000.0


def haversine_m(lat1, lon1, lat2, lon2) -> float:
    """Great-circle distance in meters. Returns nan if inputs missing."""
    if any(pd.isna(v) for v in (lat1, lon1, lat2, lon2)):
        return float("nan")
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_R_M * math.asin(min(1.0, math.sqrt(a)))


def bearing_deg(lat1, lon1, lat2, lon2) -> float:
    if any(pd.isna(v) for v in (lat1, lon1, lat2, lon2)):
        return float("nan")
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dl = math.radians(lon2 - lon1)
    x = math.sin(dl) * math.cos(phi2)
    y = math.cos(phi1) * math.sin(phi2) - math.sin(phi1) * math.cos(phi2) * math.cos(dl)
    brng = (math.degrees(math.atan2(x, y)) + 360) % 360
    return brng


def angle_diff_deg(a: float, b: float) -> float:
    if pd.isna(a) or pd.isna(b):
        return float("nan")
    d = abs(float(a) - float(b)) % 360
    return min(d, 360 - d)


FEATURE_COLUMNS = [
    "delta_t_seconds",
    "distance_m",
    "implied_speed_mps",
    "reported_speed_mps",
    "speed_delta_mps",
    "acceleration_mps2",
    "heading_change_deg",
    "reported_heading_deg",
    "altitude_m",
    "altitude_change_m",
    "vertical_rate_mps",
    "position_jump_m",
    "time_gap_anomaly",
    "speed_anomaly",
    "altitude_anomaly",
    "heading_anomaly",
    "jump_anomaly",
    "missing_fields_ratio",
]

# Thresholds (configurable defaults; documented as engineering heuristics)
DEFAULTS = {
    "max_reasonable_speed_mps": 340.0,      # ~661 kt, above typical civil airliner
    "max_reasonable_accel_mps2": 15.0,
    "max_reasonable_alt_change_m": 1500.0,   # per step (depends on dt)
    "max_reasonable_heading_change_deg": 120.0,
    "max_time_gap_seconds": 120.0,
    "jump_speed_threshold_mps": 400.0,       # implied speed from position jump
}


def extract_features_for_track(df: pd.DataFrame, config: Optional[Dict] = None) -> pd.DataFrame:
    """Compute per-observation features for a single-aircraft track sorted by timestamp.

    Expects columns: timestamp, latitude, longitude, baro_altitude/geo_altitude, velocity, heading, vertical_rate.
    """
    cfg = {**DEFAULTS, **(config or {})}
    d = df.copy().sort_values("timestamp").reset_index(drop=True)

    # Prefer baro altitude, fallback to geo
    alt = d["baro_altitude"] if "baro_altitude" in d.columns else pd.Series(np.nan, index=d.index)
    if "geo_altitude" in d.columns:
        alt = alt.where(~alt.isna(), d["geo_altitude"])
    d["_alt_m"] = alt

    d["reported_speed_mps"] = pd.to_numeric(d.get("velocity"), errors="coerce")
    d["reported_heading_deg"] = pd.to_numeric(d.get("heading"), errors="coerce")
    d["vertical_rate_mps"] = pd.to_numeric(d.get("vertical_rate"), errors="coerce")
    d["altitude_m"] = pd.to_numeric(d["_alt_m"], errors="coerce")

    prev = d.shift(1)
    dt = (pd.to_datetime(d["timestamp"], utc=True) - pd.to_datetime(prev["timestamp"], utc=True)).dt.total_seconds()
    d["delta_t_seconds"] = dt

    distances = []
    bearings = []
    for i in range(len(d)):
        if i == 0:
            distances.append(np.nan)
            bearings.append(np.nan)
        else:
            distances.append(haversine_m(d.loc[i-1, "latitude"], d.loc[i-1, "longitude"], d.loc[i, "latitude"], d.loc[i, "longitude"]))
            bearings.append(bearing_deg(d.loc[i-1, "latitude"], d.loc[i-1, "longitude"], d.loc[i, "latitude"], d.loc[i, "longitude"]))
    d["distance_m"] = distances
    d["bearing_deg"] = bearings

    d["implied_speed_mps"] = d["distance_m"] / d["delta_t_seconds"].replace({0: np.nan})
    d["speed_delta_mps"] = (d["implied_speed_mps"] - d["reported_speed_mps"]).abs()
    d["acceleration_mps2"] = (d["reported_speed_mps"] - prev["velocity"]).abs() / d["delta_t_seconds"].replace({0: np.nan})
    d["altitude_change_m"] = (d["altitude_m"] - prev["_alt_m"]).abs()
    d["heading_change_deg"] = [angle_diff_deg(d.loc[i, "reported_heading_deg"], d.loc[i-1, "reported_heading_deg"]) if i > 0 else np.nan for i in range(len(d))]
    # Consistency between reported heading and observed ground-track bearing.
    # This is evidence for rule classification; it is stored in feature_vector
    # rather than added to the Isolation Forest feature list, preserving
    # compatibility with previously saved model artifacts.
    d["heading_bearing_diff_deg"] = [
        angle_diff_deg(d.loc[i, "reported_heading_deg"], d.loc[i, "bearing_deg"]) if i > 0 else np.nan
        for i in range(len(d))
    ]
    d["position_jump_m"] = d["distance_m"]  # alias for clarity

    # Normalized anomaly indicators (0..1), heuristic. Not calibrated probabilities.
    d["time_gap_anomaly"] = (d["delta_t_seconds"].fillna(0) / cfg["max_time_gap_seconds"]).clip(0, 5) / 5
    d["speed_anomaly"] = (d["implied_speed_mps"].fillna(0) / cfg["jump_speed_threshold_mps"]).clip(0, 5) / 5
    reported_speed_anom = (d["reported_speed_mps"].fillna(0) / cfg["max_reasonable_speed_mps"]).clip(0, 3) / 3
    d["speed_anomaly"] = np.maximum(d["speed_anomaly"], reported_speed_anom)
    # altitude: normalize by per-step threshold scaled by dt (min 1s)
    dt_scale = (d["delta_t_seconds"].fillna(60).clip(lower=1) / 60.0)
    alt_threshold = cfg["max_reasonable_alt_change_m"] * dt_scale
    d["altitude_anomaly"] = (d["altitude_change_m"].fillna(0) / alt_threshold.replace({0: np.nan})).clip(0, 5) / 5
    d["altitude_anomaly"] = d["altitude_anomaly"].fillna(0)
    d["heading_anomaly"] = (d["heading_change_deg"].fillna(0) / cfg["max_reasonable_heading_change_deg"]).clip(0, 5) / 5
    jump_threshold = 5000.0 * dt_scale  # 5km per minute baseline
    d["jump_anomaly"] = (d["position_jump_m"].fillna(0) / jump_threshold.replace({0: np.nan})).clip(0, 5) / 5
    d["jump_anomaly"] = d["jump_anomaly"].fillna(0)

    # Missing field ratio
    key_fields = ["latitude", "longitude", "velocity", "heading", "baro_altitude"]
    present = d[[c for c in key_fields if c in d.columns]]
    d["missing_fields_ratio"] = present.isna().mean(axis=1) if not present.empty else 0.0

    # Replace infs
    d = d.replace([np.inf, -np.inf], np.nan)
    return d


def extract_features(df: pd.DataFrame, config: Optional[Dict] = None) -> pd.DataFrame:
    """Extract features for all aircraft tracks in the dataframe."""
    if df.empty:
        return df
    parts = []
    for icao, group in df.groupby("icao24", sort=False):
        parts.append(extract_features_for_track(group, config=config))
    out = pd.concat(parts, ignore_index=True)
    return out
