from __future__ import annotations

import hashlib
import json
import time
import multiprocessing as mp
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from collections import Counter, deque
import tldextract
from playwright.sync_api import sync_playwright

from .rules import classify_request, classify_api_event

VERSION = "0.1.0"
INSTRUMENTATION = Path(__file__).with_name("instrumentation.js")


def now():
    return datetime.now(timezone.utc).isoformat()


def registrable_domain(url: str) -> str:
    try:
        host = urlparse(url).hostname or ""
        ext = tldextract.extract(host)
        return ".".join(x for x in (ext.domain, ext.suffix) if x)
    except Exception:
        return ""


def _classify_request_item(item):
    return item


def run_scan(url: str, seconds: int, log):
    started = now()
    events = []
    requests = []
    storage = []
    console_errors = []
    page_errors = []
    site_domain = registrable_domain(url)

    request_queue: "mp.Queue" = mp.Queue()
    event_queue: "mp.Queue" = mp.Queue()

    log("Launching isolated Chromium. No existing browser profile is used.")
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=False)
        context = browser.new_context(ignore_https_errors=False)
        context.add_init_script(path=str(INSTRUMENTATION))

        def on_request(req):
            item = {
                "timestamp": now(), "url": req.url[:2000],
                "method": req.method, "resource_type": req.resource_type,
                "domain": registrable_domain(req.url),
                "third_party": bool(registrable_domain(req.url) and
                                    registrable_domain(req.url) != site_domain),
            }
            item.update(classify_request(req.url, req.resource_type))
            requests.append(item)

        page = context.new_page()
        page.on("request", on_request)
        page.on("console", lambda msg: console_errors.append(
            {"timestamp": now(), "type": msg.type, "text": msg.text[:500]}
        ) if msg.type == "error" else None)
        page.on("pageerror", lambda exc: page_errors.append(
            {"timestamp": now(), "message": str(exc)[:500]}
        ))
        log(f"Navigating to {url}")
        try:
            page.goto(url, wait_until="domcontentloaded", timeout=60000)
        except Exception as exc:
            log(f"Navigation note: {exc}")
        log(f"Browser is open for {seconds} seconds. Interact with the page if needed.")
        deadline = time.time() + seconds
        while time.time() < deadline:
            page.wait_for_timeout(500)
            try:
                snap = page.evaluate("""() => ({
                  events: window.__dt_events || [],
                  cookies: document.cookie.split(';').filter(Boolean).map(x => x.split('=')[0].trim()),
                  local: Object.keys(localStorage || {}),
                  session: Object.keys(sessionStorage || {}),
                  indexedDB: !!window.indexedDB,
                  title: document.title,
                  url: location.href
                })""")
                events = snap.get("events", [])
                storage = [{
                    "timestamp": now(),
                    "cookies_visible_to_js": snap.get("cookies", []),
                    "local_storage_keys": snap.get("local", []),
                    "session_storage_keys": snap.get("session", []),
                    "indexeddb_api_available": snap.get("indexedDB", False),
                }]
            except Exception:
                pass
        log("Collecting final browser instrumentation snapshot.")
        try:
            final_events = page.evaluate("() => window.__dt_events || []")
            events = final_events
        except Exception:
            pass
        context.close()
        browser.close()

    findings = []
    cpu_count = max(1, mp.cpu_count())
    with mp.Pool(processes=cpu_count) as pool:
        classified_requests = pool.map(_classify_request_item, requests)
    for req in classified_requests:
        if req.get("third_party"):
            findings.append({
                "category": "third_party_request",
                "severity": "info",
                "confidence": "medium",
                "evidence": {"url": req["url"], "resource_type": req["resource_type"]},
                "interpretation": "Request went to a different registrable domain; this is not by itself proof of tracking."
            })
    for event in events:
        if event.get("kind") in ("api_call", "viewability_signal",
                                "page_listener_registered", "behavioral_event_observed"):
            findings.append(classify_api_event(event))

    summary = Counter(x["category"] for x in findings)
    report = {
        "tool": "Detect Tracking", "version": VERSION,
        "scan_started_utc": started, "scan_finished_utc": now(),
        "target_url": url, "target_registrable_domain": site_domain,
        "methodology": "Instrumented Playwright Chromium session; heuristic classification.",
        "summary": dict(summary),
        "findings": findings,
        "requests": requests,
        "instrumentation_events": events,
        "storage_snapshots": storage,
        "console_errors": console_errors,
        "page_errors": page_errors,
        "integrity": {}
    }
    canonical = json.dumps(report, sort_keys=True, ensure_ascii=False).encode("utf-8")
    report["integrity"]["sha256_of_report_without_integrity_field"] = hashlib.sha256(canonical).hexdigest()
    log(f"Captured {len(requests)} requests and {len(events)} instrumentation events.")
    return report
