from __future__ import annotations
from urllib.parse import urlparse

# Conservative starter list. Expand only with a sourced, versioned rule feed.
TRACKER_HINTS = (
    "doubleclick.net", "googlesyndication.com", "google-analytics.com",
    "googletagmanager.com", "facebook.net", "connect.facebook.net",
    "hotjar.com", "segment.io", "segment.com", "amplitude.com",
    "mixpanel.com", "clarity.ms", "fullstory.com"
)
FINDING_WEIGHTS = {
    "known_tracker_domain_hint": 40,
    "third_party_request": 15,
    "behavioral_api_call": 20,
    "behavioral_listener_registered": 10,
    "behavioral_event_observed": 5,
    "viewability_signal": 5,
    "persistent_storage": 10,
    "api_call": 5,
}


def risk_weight(finding: dict) -> int:
    base = FINDING_WEIGHTS.get(finding.get("category", ""), 0)
    conf = finding.get("confidence", "low")
    mult = {"high": 1.0, "medium": 0.7, "low": 0.4}.get(conf, 0.4)
    return int(round(base * mult))


def classify_request(url: str, resource_type: str) -> dict:
    host = (urlparse(url).hostname or "").lower()
    hint = next((x for x in TRACKER_HINTS if host == x or host.endswith("." + x)), None)
    return {
        "tracker_domain_hint": hint,
        "classification": "known_tracker_domain_hint" if hint else "unclassified",
        "classification_basis": "local heuristic list" if hint else "no local rule matched"
    }


def classify_api_event(event: dict) -> dict:
    kind = event.get("kind")
    detail = event.get("detail", {})
    api = str(detail.get("api", "")).lower()
    if kind == "viewability_signal":
        return {
            "category": "viewability_signal", "severity": "info",
            "confidence": "high", "evidence": detail,
            "interpretation": "A viewability-related API was observed. This does not establish that the site performs only viewability measurement."
        }
    if kind == "page_listener_registered":
        return {
            "category": "behavioral_listener_registered", "severity": "info",
            "confidence": "high", "evidence": detail,
            "interpretation": "Page code registered a listener for this interaction type. Registration alone does not prove collection or transmission."
        }
    if kind == "behavioral_event_observed":
        return {
            "category": "behavioral_event_observed", "severity": "info",
            "confidence": "high", "evidence": detail,
            "interpretation": "This interaction occurred during the scan. Correlate with page listeners and outbound requests; the event alone is not evidence of tracking."
        }
    if kind == "api_call":
        return {
            "category": "behavioral_api_call" if any(w in api for w in
                ("fetch", "sendbeacon", "xhr", "websocket")) else "api_call",
            "severity": "warning", "confidence": "medium",
            "evidence": detail,
            "interpretation": "A monitored network API was called. Correlate timestamp, destination, request record, and payload before concluding user data was sent."
        }
    return {
        "category": "unclassified_event", "severity": "info",
        "confidence": "low", "evidence": event
    }
