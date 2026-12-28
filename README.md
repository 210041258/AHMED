# Detect Tracking — Desktop Forensic MVP

A local Windows desktop tool that launches an isolated Chromium browser, records network activity and browser storage, instruments selected JavaScript APIs, and produces a JSON evidence report.

## What it can and cannot prove

This is a **forensic triage tool**, not a guarantee that a site is safe or that every tracker is detected. It observes one browser session in an instrumented Chromium instance. It does not decrypt traffic from other apps, bypass certificate pinning, inspect other browsers, or prove the purpose of every request. Tracker classifications are heuristic and must be reviewed.

The tool distinguishes:
- **Viewability-related signals**: IntersectionObserver, Page Visibility API, and geometry/visibility measurements.
- **Behavioral signals**: page registrations for click, pointer, keyboard, input, scroll, and touch listeners; calls to fetch, XHR, and sendBeacon.
- **Persistent identifiers**: cookies, localStorage, sessionStorage, IndexedDB presence, and common ID-like names.
- **Third-party requests**: requests whose registrable domain differs from the scanned site's domain.

A viewability API being present does not prove the site only measures viewability. Likewise, an event listener does not prove data was transmitted.

## Requirements

- Windows 10/11
- Python 3.11+ (tested design target: Python 3.13)
- Internet access for installing dependencies and downloading Chromium

## Setup (PowerShell)

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m playwright install chromium
python app.py
```

If PowerShell blocks activation:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## Use

1. Enter a URL you are authorized to inspect.
2. Choose a capture duration (default 45 seconds).
3. Click **Start forensic scan**.
4. Interact with the page only as needed for your test (for example, scroll or click a consent banner).
5. Save the JSON report from the app.

The browser profile is temporary and is deleted when the scan ends. Do not enter passwords or sensitive information during testing.

## Evidence interpretation

- `behavioral_event_listener`: page registered a listener for a user interaction event.
- `behavioral_api_call`: page called a monitored API after or during the session. This alone does not establish that the payload contains user behavior.
- `outbound_channel`: monitored API sent data to a remote endpoint.
- `third_party_request`: request to a different registrable domain.
- `persistent_storage`: storage item observed; names and values may contain personal data, so reports redact values by default.
- `viewability_signal`: viewability-related API was used.

Each finding includes timestamps and a source/evidence excerpt where available. Treat unknown or ambiguous endpoints as **unclassified**, not automatically malicious.

## Limitations / next hardening steps

- Add a maintained tracker-domain feed with versioned provenance.
- Add HAR export, request initiator stacks, response-body hashing, and certificate metadata.
- Add repeatable test scenarios and baseline/differential runs (consent on/off, clean vs returning profile).
- Add optional OS-level packet capture only with explicit consent and appropriate legal authority.
- For stronger evidence, preserve the original JSON, hash it with SHA-256, record tool version, and keep an unmodified copy.

## Privacy

Reports may contain URLs, query parameters, domain names, and snippets. Review and redact before sharing. This tool does not upload scan results.
