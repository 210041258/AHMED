from __future__ import annotations
from urllib.parse import urlparse

# Conservative starter list. Expand only with a sourced, versioned rule feed.
TRACKER_HINTS = (
    "doubleclick.net", "googlesyndication.com", "google-analytics.com",
    "googletagmanager.com", "facebook.net", "connect.facebook.net",
    "hotjar.com", "segment.io", "segment.com", "amplitude.com",
    "mixpanel.com", "clarity.ms", "fullstory.com"
)
VIEWABILITY_WORDS = ("viewability", "viewable", "impression", "intersectionobserver")
BEHAVIOR_WORDS = ("click", "scroll", "mousemove", "pointer", "keypress", "session-replay",
                  "heatmap", "interaction", "behavior")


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
