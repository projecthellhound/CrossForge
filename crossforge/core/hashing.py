"""
core/hashing.py

Stateless semantic-hashing primitives used across every stage (baseline
diffing, state-change verification, forensic replay checks). Pure stdlib,
no dependency on any other crossforge layer -- lives in core/ rather than
engines/analysis/ so every layer can import it without creating an upward
dependency back into the engines package.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Any, Dict, Set


class SemanticStateHasher:
    """
    v3.0: Properly separates meaningful state from natural variance.

    FALSE POSITIVE ROOT CAUSE: v2.0 flagged endpoints as vulnerable when
    timestamps, request IDs, or cache fields changed between two responses.
    That's not state modification—that's clock ticking.

    This hasher strips ALL volatile system fields before hashing, leaving
    only business-logic state: balances, names, roles, settings, statuses.
    """

    # Fields that change naturally on every response—never meaningful for CSRF
    _VOLATILE_JSON_KEYS: Set[str] = {
        "timestamp", "ts", "time", "datetime", "created_at", "updated_at",
        "expires_at", "last_seen", "last_modified", "modified_at", "refreshed_at",
        "request_id", "requestid", "req_id", "reqid", "trace_id", "traceid",
        "correlation_id", "x_request_id", "nonce", "jti", "iat", "exp",
        "session_id", "sessionid", "_session", "sid", "etag", "version",
        "cache_key", "cache_control", "_id", "_ts", "_version", "_etag",
        "generated", "generated_at", "response_time", "elapsed", "duration",
        "server_time", "age", "uuid", "guid", "random", "rand", "seed",
    }

    # HTML patterns that indicate volatile content (not business state)
    _VOLATILE_HTML_RE = [
        re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?'),
        re.compile(r'nonce=["\']?[a-zA-Z0-9+/=_\-]{8,}["\']?', re.I),
        re.compile(r'_=[0-9]{10,13}'),                     # jQuery cache-buster
        re.compile(r'v=[0-9a-f]{8,}'),                     # asset versioning
        re.compile(r'"(request_id|trace_id|nonce|jti)"\s*:\s*"[^"]{4,}"', re.I),
        re.compile(r'csrf[_\-]?token["\']?\s*[:=]\s*["\']?[a-zA-Z0-9+/=_\-]{8,}', re.I),
        re.compile(r'<meta[^>]+csrf[^>]+>', re.I),
    ]

    # Success indicators: these ARE meaningful—state changed
    _SUCCESS_KEYWORDS = frozenset([
        "success", "created", "updated", "saved", "accepted", "processed",
        "completed", "confirmed", "approved", "transferred", "deleted",
        "added", "removed", "changed", "modified", "submitted", "executed",
    ])

    # Error/rejection indicators: these mean validation occurred
    _REJECTION_KEYWORDS = frozenset([
        "error", "invalid", "rejected", "denied", "unauthorized", "forbidden",
        "bad request", "not found", "conflict", "failed", "expired", "mismatch",
        "token", "csrf", "forgery", "forged",
    ])

    # Cache hit indicators in response headers
    _CACHE_HIT_HEADERS = {"x-cache", "cf-cache-status", "x-drupal-cache",
                          "x-varnish", "x-proxy-cache", "x-nginx-cache"}

    @classmethod
    def hash_json(cls, obj: Any, depth: int = 0) -> str:
        """Hash only semantically meaningful fields from a JSON object."""
        if depth > 8:
            return hashlib.sha256(str(obj).encode()).hexdigest()[:16]

        if isinstance(obj, dict):
            meaningful = {}
            for k, v in obj.items():
                if k.lower().replace("-", "_") not in cls._VOLATILE_JSON_KEYS:
                    meaningful[k] = cls._stable_value(v, depth + 1)
            return hashlib.sha256(
                json.dumps(meaningful, sort_keys=True, default=str).encode()
            ).hexdigest()

        if isinstance(obj, list):
            parts = [cls._stable_value(item, depth + 1) for item in obj[:50]]
            return hashlib.sha256(json.dumps(parts, default=str).encode()).hexdigest()

        return hashlib.sha256(str(obj).encode()).hexdigest()

    @classmethod
    def _stable_value(cls, v: Any, depth: int) -> Any:
        if isinstance(v, dict):
            return {k: cls._stable_value(vv, depth + 1)
                    for k, vv in v.items()
                    if k.lower().replace("-","_") not in cls._VOLATILE_JSON_KEYS}
        if isinstance(v, list):
            return [cls._stable_value(item, depth + 1) for item in v[:20]]
        return v

    @classmethod
    def hash_html(cls, html: str) -> str:
        """Hash HTML after stripping all volatile markers."""
        cleaned = html
        for pat in cls._VOLATILE_HTML_RE:
            cleaned = pat.sub("__V__", cleaned)
        return hashlib.sha256(cleaned.encode("utf-8", errors="replace")).hexdigest()

    @classmethod
    def hash_response(cls, response: requests.Response) -> str:
        """Smart hash: detects content type, applies appropriate hasher."""
        ct = response.headers.get("Content-Type", "")
        body = response.text or ""
        if "json" in ct:
            try:
                return cls.hash_json(response.json())
            except Exception:
                pass
        return cls.hash_html(body)

    @classmethod
    def is_response_cached(cls, response: requests.Response) -> bool:
        """Returns True if the response came from a cache—NOT from live computation."""
        hdrs_lower = {k.lower(): v.lower() for k, v in response.headers.items()}
        for ch in cls._CACHE_HIT_HEADERS:
            val = hdrs_lower.get(ch, "")
            if any(x in val for x in ("hit", "cached", "true", "1", "fresh")):
                return True
        # Age header > 10s strongly suggests caching
        try:
            age = int(hdrs_lower.get("age", "0"))
            if age > 10:
                return True
        except (ValueError, TypeError):
            pass
        return False

    @classmethod
    def response_semantic_meaning(cls, response: requests.Response,
                                  baseline_body: str = "") -> Dict[str, Any]:
        """
        Extracts semantic meaning from response—what did the server actually do?
        Returns a dict with keys: success, rejected, cached, state_change_evidence.
        """
        body = (response.text or "").lower()
        cached = cls.is_response_cached(response)
        has_success = any(kw in body for kw in cls._SUCCESS_KEYWORDS)
        has_rejection = any(kw in body for kw in cls._REJECTION_KEYWORDS)

        # Look for state change evidence: transaction IDs, confirmation numbers
        state_evidence = {}
        for pattern, name in [
            (r'(?:transaction|tx)[_\-]?id["\s:=]+([a-zA-Z0-9\-]{4,})', "transaction_id"),
            (r'confirmation[_\-]?(?:number|code)["\s:=]+([a-zA-Z0-9\-]{4,})', "confirmation"),
            (r'balance["\s:=]+[\$€£]?([\d,\.]+)', "balance"),
            (r'order[_\-]?id["\s:=]+([a-zA-Z0-9\-]{4,})', "order_id"),
            (r'receipt[_\-]?(?:id|number)["\s:=]+([a-zA-Z0-9\-]{4,})', "receipt"),
        ]:
            m = re.search(pattern, response.text or "", re.I)
            if m:
                state_evidence[name] = m.group(1)

        # Baseline comparison for regression detection
        body_changed = False
        if baseline_body:
            bl_hash = cls.hash_html(baseline_body)
            resp_hash = cls.hash_html(response.text or "")
            body_changed = (bl_hash != resp_hash)

        return {
            "success": has_success and not has_rejection,
            "rejected": has_rejection,
            "cached": cached,
            "state_change_evidence": state_evidence,
            "body_meaningfully_changed": body_changed,
            "status_code": response.status_code,
        }


class SemanticHasher:
    _VOLATILE_PATTERNS = [
        re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}'),
        re.compile(r'\d{1,2}:\d{2}(:\d{2})?\s*(am|pm)?', re.I),
        re.compile(r'nonce=["\']?[a-zA-Z0-9+/=]{8,}'),
        re.compile(r'_=[0-9]{10,}'),
        re.compile(r'[a-f0-9]{32,}'),
        re.compile(r'Last.?updated?:.*?(\n|<)', re.I | re.S),
    ]

    @classmethod
    def normalize(cls, html: str) -> str:
        for pat in cls._VOLATILE_PATTERNS:
            html = pat.sub("__VOLATILE__", html)
        return html

    @classmethod
    def hash(cls, html: str) -> str:
        return hashlib.sha256(cls.normalize(html).encode()).hexdigest()[:20]

    @classmethod
    def structural_sim_delta(cls, a: str, b: str) -> float:
        na, nb = cls.normalize(a), cls.normalize(b)
        def _grams(s: str) -> Set[str]:
            return {s[i:i+4] for i in range(len(s)-3)}
        ga, gb = _grams(na), _grams(nb)
        if not ga and not gb: return 0.0
        union = ga | gb; inter = ga & gb
        return 1.0 - (len(inter) / len(union)) if union else 0.0
