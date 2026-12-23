from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
import json
import math
import pandas as pd
import numpy as np


REQUIRED_COLUMNS = {"timestamp", "icao24", "latitude", "longitude"}
OPTIONAL_COLUMNS = {
    "callsign", "baro_altitude", "geo_altitude", "velocity", "heading",
    "vertical_rate", "on_ground", "squawk", "source", "flight_id"
}

# Canonical column mapping candidates (lowercased)
COLUMN_ALIASES = {
    "timestamp": ["timestamp", "time", "time_position", "last_contact", "obs_time", "ts"],
    "icao24": ["icao24", "icao", "hex", "aircraft_id", "icao_address"],
    "callsign": ["callsign", "call_sign", "flight", "cs"],
    "latitude": ["latitude", "lat"],
    "longitude": ["longitude", "lon", "lng"],
    "baro_altitude": ["baro_altitude", "baroaltitude", "altitude", "alt_baro", "alt"],
    "geo_altitude": ["geo_altitude", "geoaltitude", "alt_geom"],
    "velocity": ["velocity", "speed", "ground_speed", "gs", "vel"],
    "heading": ["heading", "track", "true_track", "hdg"],
    "vertical_rate": ["vertical_rate", "vertrate", "vr", "roc"],
    "on_ground": ["on_ground", "onground"],
    "squawk": ["squawk"],
    "source": ["source", "datasource"],
}


@dataclass
class ValidationIssue:
    row_index: Optional[int]
    column: Optional[str]
    severity: str  # error|warning|info
    code: str
    message: str


@dataclass
class ValidationReport:
    total_rows: int = 0
    valid_rows: int = 0
    invalid_rows: int = 0
    duplicate_rows: int = 0
    issues: List[ValidationIssue] = field(default_factory=list)
    columns_present: List[str] = field(default_factory=list)
    columns_missing_required: List[str] = field(default_factory=list)
    columns_mapped: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_rows": self.total_rows,
            "valid_rows": self.valid_rows,
            "invalid_rows": self.invalid_rows,
            "duplicate_rows": self.duplicate_rows,
            "issue_count": len(self.issues),
            "issues": [asdict(i) for i in self.issues[:500]],  # cap for storage
            "columns_present": self.columns_present,
            "columns_missing_required": self.columns_missing_required,
            "columns_mapped": self.columns_mapped,
        }

    @property
    def has_blocking_errors(self) -> bool:
        return bool(self.columns_missing_required)


def _normalize_columns(df: pd.DataFrame) -> tuple[pd.DataFrame, Dict[str, str]]:
    lower_map = {c.lower().strip(): c for c in df.columns}
    rename = {}
    mapped = {}
    for canonical, aliases in COLUMN_ALIASES.items():
        for alias in aliases:
            if alias in lower_map:
                rename[lower_map[alias]] = canonical
                mapped[canonical] = lower_map[alias]
                break
    out = df.rename(columns=rename)
    return out, mapped


def _coerce_timestamp(series: pd.Series) -> pd.Series:
    """Supports unix seconds, unix ms, or ISO strings."""
    try:
        is_num = pd.api.types.is_numeric_dtype(series)
    except Exception:
        is_num = False
    if is_num:
        s = pd.to_numeric(series, errors="coerce")
        # Heuristic: ms if very large
        median = s.dropna().median() if not s.dropna().empty else 0
        if median > 10_000_000_000:
            return pd.to_datetime(s, unit="ms", utc=True, errors="coerce")
        return pd.to_datetime(s, unit="s", utc=True, errors="coerce")
    return pd.to_datetime(series, utc=True, errors="coerce")


def load_adsb_file(path: str) -> pd.DataFrame:
    lower = path.lower()
    if lower.endswith(".csv"):
        return pd.read_csv(path)
    if lower.endswith(".json"):
        # supports list-of-objects or {"states": [...]} (OpenSky-like) or {"data": [...]}
        with open(path, "r", encoding="utf-8") as f:
            obj = json.load(f)
        if isinstance(obj, list):
            return pd.DataFrame(obj)
        if isinstance(obj, dict):
            for key in ("data", "observations", "records", "states"):
                if key in obj and isinstance(obj[key], list):
                    rows = obj[key]
                    # OpenSky states vector format
                    if key == "states" and rows and isinstance(rows[0], list):
                        cols = ["icao24", "callsign", "origin_country", "time_position", "last_contact",
                                "longitude", "latitude", "baro_altitude", "on_ground", "velocity",
                                "heading", "vertical_rate", "sensors", "geo_altitude", "squawk", "spi", "position_source"]
                        return pd.DataFrame(rows, columns=cols[:len(rows[0])])
                    return pd.DataFrame(rows)
        raise ValueError("Unsupported JSON structure. Expected list or object with data/observations/records/states.")
    if lower.endswith(".parquet"):
        return pd.read_parquet(path)
    raise ValueError(f"Unsupported file format: {path}. Supported: CSV, JSON, Parquet.")


def validate_and_normalize(df: pd.DataFrame, source_name: str = "upload") -> tuple[pd.DataFrame, ValidationReport]:
    report = ValidationReport(total_rows=len(df), columns_present=list(df.columns))
    df, mapped = _normalize_columns(df.copy())
    report.columns_mapped = mapped

    missing = sorted(list(REQUIRED_COLUMNS - set(df.columns)))
    report.columns_missing_required = missing
    for col in missing:
        report.issues.append(ValidationIssue(None, col, "error", "MISSING_REQUIRED_COLUMN",
                                             f"Required column '{col}' is missing. Provide it or map it."))
    if missing:
        # Still return df for inspection; caller should block ingestion.
        report.invalid_rows = len(df)
        return df, report

    # Ensure optional columns exist
    for col in OPTIONAL_COLUMNS:
        if col not in df.columns:
            df[col] = np.nan

    # Coerce types
    df["timestamp"] = _coerce_timestamp(df["timestamp"])
    df["icao24"] = df["icao24"].astype(str).str.strip().str.lower()
    df["callsign"] = df["callsign"].astype(str).str.strip().replace({"nan": "", "None": ""})
    for col in ["latitude", "longitude", "baro_altitude", "geo_altitude", "velocity", "heading", "vertical_rate"]:
        df[col] = pd.to_numeric(df[col], errors="coerce")
    if "on_ground" in df.columns:
        df["on_ground"] = df["on_ground"].map(
            {True: True, False: False, 1: True, 0: False, "true": True, "false": False, "True": True, "False": False}
        )

    # Row-level validation
    invalid_mask = pd.Series(False, index=df.index)

    # timestamp
    bad_ts = df["timestamp"].isna()
    for idx in df.index[bad_ts][:50]:
        report.issues.append(ValidationIssue(int(idx), "timestamp", "error", "INVALID_TIMESTAMP", "Timestamp is missing or invalid."))
    invalid_mask |= bad_ts

    # icao24
    bad_icao = df["icao24"].isna() | (df["icao24"] == "") | (df["icao24"] == "nan") | (~df["icao24"].str.match(r"^[a-z0-9]{3,8}$", na=False))
    for idx in df.index[bad_icao][:50]:
        report.issues.append(ValidationIssue(int(idx), "icao24", "error", "INVALID_ICAO24", "icao24 is missing or malformed."))
    invalid_mask |= bad_icao

    # lat/lon
    bad_lat = df["latitude"].isna() | (df["latitude"] < -90) | (df["latitude"] > 90)
    bad_lon = df["longitude"].isna() | (df["longitude"] < -180) | (df["longitude"] > 180)
    for idx in df.index[bad_lat][:50]:
        report.issues.append(ValidationIssue(int(idx), "latitude", "error", "INVALID_LATITUDE", "Latitude missing or outside [-90, 90]."))
    for idx in df.index[bad_lon][:50]:
        report.issues.append(ValidationIssue(int(idx), "longitude", "error", "INVALID_LONGITUDE", "Longitude missing or outside [-180, 180]."))
    invalid_mask |= bad_lat | bad_lon

    # altitude plausibility (warning unless extreme)
    if "baro_altitude" in df.columns:
        bad_alt = df["baro_altitude"].notna() & ((df["baro_altitude"] < -1000) | (df["baro_altitude"] > 60000))
        for idx in df.index[bad_alt][:30]:
            report.issues.append(ValidationIssue(int(idx), "baro_altitude", "warning", "IMPLAUSIBLE_ALTITUDE", "Altitude outside plausible range (-1000..60000 m)."))
        # don't mark invalid solely for implausible altitude; keep for analysis

    # velocity
    bad_vel = df["velocity"].notna() & ((df["velocity"] < 0) | (df["velocity"] > 700))
    for idx in df.index[bad_vel][:30]:
        report.issues.append(ValidationIssue(int(idx), "velocity", "warning", "IMPLAUSIBLE_VELOCITY", "Velocity outside plausible range (0..700 m/s)."))

    # heading
    bad_hdg = df["heading"].notna() & ((df["heading"] < 0) | (df["heading"] > 360))
    for idx in df.index[bad_hdg][:30]:
        report.issues.append(ValidationIssue(int(idx), "heading", "warning", "INVALID_HEADING", "Heading outside [0, 360]."))

    # Duplicates (same aircraft, timestamp, position)
    dup_subset = ["icao24", "timestamp", "latitude", "longitude"]
    dup_mask = df.duplicated(subset=dup_subset, keep="first")
    report.duplicate_rows = int(dup_mask.sum())
    if report.duplicate_rows:
        report.issues.append(ValidationIssue(None, None, "warning", "DUPLICATE_ROWS",
                                             f"Found {report.duplicate_rows} duplicate observation rows (same icao24/timestamp/position)."))

    # Sort and compute basic data-quality flags
    df = df.sort_values(["icao24", "timestamp"]).reset_index(drop=True)
    df["is_invalid"] = invalid_mask.values
    df["is_duplicate"] = dup_mask.values
    df["data_quality_flag"] = "ok"
    df.loc[df["is_duplicate"], "data_quality_flag"] = "duplicate"
    df.loc[df["is_invalid"], "data_quality_flag"] = "invalid"
    # mark implausible-but-kept
    implausible = (
        (df["baro_altitude"].notna() & ((df["baro_altitude"] < -1000) | (df["baro_altitude"] > 60000))) |
        (df["velocity"].notna() & ((df["velocity"] < 0) | (df["velocity"] > 700))) |
        (df["heading"].notna() & ((df["heading"] < 0) | (df["heading"] > 360)))
    )
    df.loc[implausible & ~df["is_invalid"], "data_quality_flag"] = "implausible"

    report.valid_rows = int((~df["is_invalid"]).sum())
    report.invalid_rows = int(df["is_invalid"].sum())
    report.total_rows = len(df)
    return df, report
