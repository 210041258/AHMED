from __future__ import annotations

import json
import time
from abc import ABC, abstractmethod
from collections import Counter
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from playwright.sync_api import sync_playwright, Browser, BrowserContext, Page

from detect_tracking.rules import classify_request, classify_api_event, risk_weight
from detect_tracking.utils import registrable_domain, sha256_json

VERSION = "0.1.0"


def _iso_utc(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    try:
        return datetime.fromtimestamp(float(value), timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError):
        return None


# ── Data objects ──────────────────────────────────────────────────────

@dataclass(frozen=True)
class ScanConfig:
    url: str
    seconds: int
    headless: bool = False
    timeout_ms: int = 60_000
    poll_interval_ms: int = 500


@dataclass
class Finding:
    category: str
    severity: str
    confidence: str
    evidence: dict[str, Any]
    interpretation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    tool: str = "Detect Tracking"
    version: str = VERSION
    scan_started_utc: float = 0.0
    scan_finished_utc: float = 0.0
    target_url: str = ""
    target_registrable_domain: str = ""
    methodology: str = (
        "Instrumented Playwright Chromium session; heuristic classification."
    )
    summary: dict[str, int] = field(default_factory=dict)
    tracking_risk_score: int = 0
    findings: list[Finding] = field(default_factory=list)
    requests: list[dict[str, Any]] = field(default_factory=list)
    instrumentation_events: list[dict[str, Any]] = field(default_factory=list)
    storage_snapshots: list[dict[str, Any]] = field(default_factory=list)
    console_errors: list[dict[str, Any]] = field(default_factory=list)
    page_errors: list[dict[str, Any]] = field(default_factory=list)
    integrity: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "scan_started_utc": self.scan_started_utc,
            "scan_finished_utc": self.scan_finished_utc,
            "target_url": self.target_url,
            "target_registrable_domain": self.target_registrable_domain,
            "methodology": self.methodology,
            "summary": self.summary,
            "tracking_risk_score": self.tracking_risk_score,
            "findings": [f.to_dict() for f in self.findings],
            "requests": self.requests,
            "instrumentation_events": self.instrumentation_events,
            "storage_snapshots": self.storage_snapshots,
            "console_errors": self.console_errors,
            "page_errors": self.page_errors,
            "integrity": self.integrity,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


# ── Abstract rule interfaces (polymorphism) ───────────────────────────

class RequestClassifier(ABC):
    @abstractmethod
    def classify(self, url: str, resource_type: str) -> dict[str, Any]:
        ...


class ApiEventClassifier(ABC):
    @abstractmethod
    def classify(self, event: dict[str, Any]) -> Finding:
        ...


class RiskScorer(ABC):
    @abstractmethod
    def weight(self, finding: Finding) -> int:
        ...


class DefaultRequestClassifier(RequestClassifier):
    def classify(self, url: str, resource_type: str) -> dict[str, Any]:
        return classify_request(url, resource_type)


class DefaultApiEventClassifier(ApiEventClassifier):
    def classify(self, event: dict[str, Any]) -> Finding:
        result = classify_api_event(event)
        return Finding(
            category=result.get("category", "unknown"),
            severity=result.get("severity", "info"),
            confidence=result.get("confidence", "low"),
            evidence=result.get("evidence", {}),
            interpretation=result.get("interpretation", ""),
        )


class DefaultRiskScorer(RiskScorer):
    def weight(self, finding: Finding) -> int:
        return risk_weight(finding.to_dict())


# ── Browser session management ────────────────────────────────────────

class BrowserSession:
    """Encapsulates Playwright browser lifecycle."""

    def __init__(self, headless: bool = False) -> None:
        self._playwright = sync_playwright().start()
        self._browser: Optional[Browser] = None
        self._context: Optional[BrowserContext] = None
        self._page: Optional[Page] = None
        self._headless = headless

    def launch(self, init_script_path: str) -> Page:
        self._browser = self._playwright.chromium.launch(headless=self._headless)
        self._context = self._browser.new_context(ignore_https_errors=False)
        self._context.add_init_script(path=init_script_path)
        self._page = self._context.new_page()
        return self._page

    def close(self) -> None:
        if self._context:
            self._context.close()
        if self._browser:
            self._browser.close()
        self._playwright.stop()

    @property
    def page(self) -> Optional[Page]:
        return self._page

    @property
    def context(self) -> Optional[BrowserContext]:
        return self._context


# ── Main scanner (orchestrator) ──────────────────────────────────────

class TrackingScanner:
    """Orchestrates a forensic tracking scan using OOP composition."""

    INSTRUMENTATION_JS = Path(__file__).with_name("instrumentation.js")

    def __init__(
        self,
        request_classifier: Optional[RequestClassifier] = None,
        api_event_classifier: Optional[ApiEventClassifier] = None,
        risk_scorer: Optional[RiskScorer] = None,
    ) -> None:
        self._request_classifier = request_classifier or DefaultRequestClassifier()
        self._api_event_classifier = api_event_classifier or DefaultApiEventClassifier()
        self._risk_scorer = risk_scorer or DefaultRiskScorer()

    def scan(self, config: ScanConfig, log: Callable[[str], None]) -> ScanReport:
        report = ScanReport()
        report.scan_started_utc = time.time()
        report.target_url = config.url
        report.target_registrable_domain = registrable_domain(config.url)

        site_domain = report.target_registrable_domain
        requests: list[dict[str, Any]] = []
        events: list[dict[str, Any]] = []
        storage: list[dict[str, Any]] = []
        console_errors: list[dict[str, Any]] = []
        page_errors: list[dict[str, Any]] = []

        log("Launching isolated Chromium. No existing browser profile is used.")

        session = BrowserSession(headless=config.headless)
        try:
            page = session.launch(str(self.INSTRUMENTATION_JS))

            seen_events: set[tuple[Any, ...]] = set()

            def collect_events(candidate: list[dict[str, Any]]) -> None:
                for event in candidate:
                    key = (
                        event.get("t"),
                        event.get("kind"),
                        json.dumps(event.get("detail", {}), sort_keys=True, default=str),
                    )
                    if key not in seen_events:
                        seen_events.add(key)
                        events.append(event)

            def on_request(req) -> None:
                domain = registrable_domain(req.url)
                item = {
                    "timestamp": time.time(),
                    "url": req.url[:2000],
                    "method": req.method,
                    "resource_type": req.resource_type,
                    "domain": domain,
                    "third_party": bool(domain and domain != site_domain),
                }
                item.update(self._request_classifier.classify(req.url, req.resource_type))
                requests.append(item)

            page.on("request", on_request)
            page.on("console", lambda msg: console_errors.append(
                {"timestamp": time.time(), "type": msg.type, "text": msg.text[:500]}
            ) if msg.type == "error" else None)
            page.on("pageerror", lambda exc: page_errors.append(
                {"timestamp": time.time(), "message": str(exc)[:500]}
            ))

            log(f"Navigating to {config.url}")
            try:
                page.goto(config.url, wait_until="domcontentloaded", timeout=config.timeout_ms)
            except Exception as exc:
                log(f"Navigation note: {exc}")

            log(f"Browser is open for {config.seconds} seconds. Interact with the page if needed.")
            deadline = time.time() + config.seconds
            while time.time() < deadline:
                page.wait_for_timeout(config.poll_interval_ms)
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
                    collect_events(snap.get("events", []))
                    storage = [{
                        "timestamp": time.time(),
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
                collect_events(final_events)
            except Exception:
                pass
        finally:
            session.close()

        findings = self._build_findings(requests, events)

        summary = Counter(f.category for f in findings)
        risk_score = min(100, sum(self._risk_scorer.weight(f) for f in findings))

        report.scan_finished_utc = time.time()
        report.summary = dict(summary)
        report.summary["requests_total"] = len(requests)
        report.summary["instrumentation_events_total"] = len(events)
        report.tracking_risk_score = risk_score
        report.findings = findings
        report.requests = requests
        report.instrumentation_events = events
        report.storage_snapshots = storage
        report.console_errors = console_errors
        report.page_errors = page_errors

        flow_hash = sha256_json([{"url": r.get("url"), "method": r.get("method")} for r in requests])
        report.integrity["sha256_request_flow"] = flow_hash
        payload = report.to_dict()
        payload.pop("integrity", None)
        report.integrity["sha256_report_without_integrity"] = sha256_json(payload)

        log(f"Captured {len(requests)} requests and {len(events)} instrumentation events.")
        return report

    def _build_findings(
        self,
        requests: list[dict[str, Any]],
        events: list[dict[str, Any]],
    ) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._third_party_findings(requests))
        findings.extend(self._event_findings(events))
        return findings

    def _third_party_findings(
        self,
        requests: list[dict[str, Any]],
    ) -> list[Finding]:
        groups: dict[tuple[str, str], dict[str, Any]] = {}
        for req in requests:
            if not req.get("third_party"):
                continue
            domain = req.get("domain") or "unknown"
            resource_type = req.get("resource_type") or "unknown"
            key = (domain, resource_type)
            group = groups.get(key)
            if group is None:
                group = {
                    "count": 0,
                    "first_seen": None,
                    "last_seen": None,
                    "examples": [],
                }
                groups[key] = group
            group["count"] += 1
            timestamp = req.get("timestamp")
            if group["first_seen"] is None or (
                timestamp is not None and timestamp < group["first_seen"]
            ):
                group["first_seen"] = timestamp
            if group["last_seen"] is None or (
                timestamp is not None and timestamp > group["last_seen"]
            ):
                group["last_seen"] = timestamp
            if len(group["examples"]) < 5 and req.get("url"):
                group["examples"].append(req["url"])

        findings: list[Finding] = []
        for (domain, resource_type), group in groups.items():
            findings.append(Finding(
                category="third_party_request",
                severity="info",
                confidence="medium",
                evidence={
                    "domain": domain,
                    "resource_type": resource_type,
                    "request_count": group["count"],
                    "first_seen_utc": _iso_utc(group["first_seen"]),
                    "last_seen_utc": _iso_utc(group["last_seen"]),
                    "sample_urls": group["examples"],
                },
                interpretation=(
                    f"{group['count']} request(s) to {domain} for {resource_type}; "
                    "a third-party request is not by itself proof of tracking."
                ),
            ))
        return findings

    def _event_findings(
        self,
        events: list[dict[str, Any]],
    ) -> list[Finding]:
        relevant_kinds = {
            "api_call",
            "viewability_signal",
            "page_listener_registered",
            "behavioral_event_observed",
        }
        groups: dict[tuple[Any, ...], dict[str, Any]] = {}
        for event in events:
            kind = event.get("kind")
            if kind not in relevant_kinds:
                continue
            detail = event.get("detail") or {}
            if kind == "page_listener_registered":
                key = (kind, str(detail.get("event")), str(detail.get("target")))
            elif kind == "api_call":
                key = (kind, str(detail.get("api")), str(detail.get("destination")))
            elif kind == "behavioral_event_observed":
                key = (kind, str(detail.get("event")), str(detail.get("target")))
            else:
                key = (kind, str(detail.get("api")), str(detail.get("event")))

            group = groups.get(key)
            if group is None:
                group = {
                    "count": 0,
                    "first_seen": None,
                    "last_seen": None,
                    "sample": event,
                }
                groups[key] = group
            group["count"] += 1
            stamp = event.get("t")
            if group["first_seen"] is None or (
                stamp is not None and stamp < group["first_seen"]
            ):
                group["first_seen"] = stamp
            if group["last_seen"] is None or (
                stamp is not None and stamp > group["last_seen"]
            ):
                group["last_seen"] = stamp
            group["sample"] = event

        findings: list[Finding] = []
        for group in groups.values():
            classified = self._api_event_classifier.classify(group["sample"])
            evidence = dict(classified.evidence) if isinstance(classified.evidence, dict) else {}
            findings.append(Finding(
                category=classified.category,
                severity=classified.severity,
                confidence=classified.confidence,
                evidence={
                    "event_count": group["count"],
                    "first_seen": group["first_seen"],
                    "last_seen": group["last_seen"],
                    "sample": evidence,
                },
                interpretation=(
                    f"{classified.interpretation} "
                    f"Aggregated {group['count']} matching event(s)."
                ),
            ))
        return findings


# ── Module-level convenience function (backward compatible) ───────────

def run_scan(url: str, seconds: int, log: Callable[[str], None]) -> dict[str, Any]:
    scanner = TrackingScanner()
    config = ScanConfig(url=url, seconds=seconds)
    report = scanner.scan(config, log)
    return report.to_dict()
