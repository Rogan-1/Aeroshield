from __future__ import annotations

from typing import Dict, List, Tuple

# Defensive recommendations. These are investigation/mitigation suggestions, not automatic actions.
RECOMMENDATIONS = {
    "normal": {
        "title": "No anomaly detected",
        "actions": [
            "Continue routine monitoring.",
            "Retain observation in baseline history for trend analysis.",
        ],
        "operator": ["No operator action required."],
        "system": [],
    },
    "suspicious": {
        "title": "Suspicious behaviour",
        "actions": [
            "Review recent trajectory and timing consistency for the aircraft.",
            "Compare with adjacent observations and nearby tracks.",
            "Check for data-quality issues before escalating as a security event.",
        ],
        "operator": ["Open an investigation if behaviour persists across multiple observations."],
        "system": ["Preserve raw observations and model evidence."],
    },
    "spoofing": {
        "title": "Possible spoofing",
        "actions": [
            "Cross-check the track against independent surveillance sources where available (e.g., secondary radar/MLAT/flight-plan context).",
            "Validate identity-position consistency and look for conflicting tracks for the same identifier.",
            "Inspect message-origin characteristics in receiver logs if available.",
        ],
        "operator": ["Do not treat as confirmed spoofing without corroboration.", "Escalate to aviation security/ATC surveillance engineering per local procedure."],
        "system": ["Increase monitoring for the affected ICAO/callsign.", "Preserve evidence and audit trail."],
    },
    "replay": {
        "title": "Possible replay anomaly",
        "actions": [
            "Review timestamps, message freshness, and repeated observation patterns.",
            "Check for duplicate payloads and stale position reports.",
            "Validate receiver clock synchronization and data pipeline delays.",
        ],
        "operator": ["Correlate with source logs before classifying as malicious replay."],
        "system": ["Flag repeated/stale observations and preserve original timestamps."],
    },
    "injection": {
        "title": "Possible fake aircraft injection",
        "actions": [
            "Correlate the track with independent surveillance and available flight context.",
            "Verify whether the aircraft appears in trusted flight-plan/operational sources (if available).",
            "Examine track origin, first appearance, and kinematic plausibility.",
        ],
        "operator": ["Absence of corroboration alone is not proof of injection; treat as a lead."],
        "system": ["Isolate affected records for review; do not delete original data."],
    },
    "modification": {
        "title": "Possible message modification",
        "actions": [
            "Validate message integrity and compare against adjacent observations.",
            "Check for abrupt field changes (position/altitude/identity) inconsistent with motion.",
            "Compare with independent surveillance sources where available.",
        ],
        "operator": ["Review raw message sequence and receiver quality indicators."],
        "system": ["Retain original and parsed fields for forensic review."],
    },
    "data_interruption": {
        "title": "Possible data interruption / availability anomaly",
        "actions": [
            "Check receiver health, network connectivity, and feed continuity.",
            "Inspect for coverage gaps or expected surveillance blind spots.",
            "Review alternative surveillance sources for the same time window.",
        ],
        "operator": ["Do not classify as denial-of-service from message gaps alone; confirm with infrastructure telemetry."],
        "system": ["Monitor message-rate and gap metrics; alert on sustained outages."],
    },
    "unclassified": {
        "title": "Unclassified anomaly",
        "actions": [
            "Perform manual review of the observation and surrounding track.",
            "Collect additional context (flight plan, adjacent messages, receiver status).",
            "Re-evaluate after more observations are available.",
        ],
        "operator": ["Assign to analyst for triage."],
        "system": ["Preserve model output and feature evidence."],
    },
}

# Measures AeroShield can implement vs external recommendations
AEROSHIELD_CONTROLS = [
    "Validate incoming ADS-B data fields and timestamps.",
    "Preserve raw observations and audit logs.",
    "Score anomalies and assign severity with evidence.",
    "Generate explainable alerts for human review.",
    "Track incident status and investigation notes.",
    "Support offline dataset replay and simulated scenarios.",
]
EXTERNAL_RECOMMENDATIONS = [
    "Cross-check with independent surveillance sources (radar/MLAT).",
    "Apply cryptographic/authentication mechanisms where supported by aviation ecosystem.",
    "Harden receiver/network infrastructure and monitor availability.",
    "Coordinate with ATC/security operations per organizational procedure.",
    "Apply software/security patches to surveillance systems (authorized change control).",
]


def get_recommendation(classification: str) -> Dict:
    key = (classification or "unclassified").lower().replace("possible_", "").replace(" ", "_")
    # normalize known labels
    mapping = {
        "normal": "normal",
        "suspicious_behaviour": "suspicious",
        "suspicious": "suspicious",
        "spoofing": "spoofing",
        "replay": "replay",
        "injection": "injection",
        "modification": "modification",
        "data_interruption": "data_interruption",
        "unclassified_anomaly": "unclassified",
        "unclassified": "unclassified",
    }
    k = mapping.get(key, "unclassified")
    rec = RECOMMENDATIONS.get(k, RECOMMENDATIONS["unclassified"]).copy()
    rec["classification_key"] = k
    rec["aeroshield_controls"] = AEROSHIELD_CONTROLS
    rec["external_recommendations"] = EXTERNAL_RECOMMENDATIONS
    rec["safety_note"] = (
        "AeroShield provides monitoring and decision support only. It must not automatically change aircraft routes, "
        "transmit operational commands, or interfere with aviation equipment."
    )
    return rec
