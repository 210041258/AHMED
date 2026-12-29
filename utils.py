from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import tldextract


def now():
    return datetime.now(timezone.utc).isoformat()


def registrable_domain(url: str) -> str:
    try:
        host = urlparse(url).hostname or ""
        ext = tldextract.extract(host)
        return ".".join(x for x in (ext.domain, ext.suffix) if x)
    except Exception:
        return ""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_json(obj) -> str:
    canonical = json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return sha256_bytes(canonical)


def truncate(value: str, limit: int = 2000) -> str:
    return value[:limit] if value else value


def safe_host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""
