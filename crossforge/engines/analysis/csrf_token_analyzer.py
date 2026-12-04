"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: _extract_tokens, TokenEntropyAnalyzer, TokenRotationAnalyzer, TokenScopeAnalyzer, CSRFTokenManager, CSRFBaselineCollector
"""
from __future__ import annotations

# ═══════════════════════════════════════════════════════════════════════════════
# §1  STDLIB IMPORTS (restored -- see MIGRATION_NOTES.md)
# ═══════════════════════════════════════════════════════════════════════════════
import argparse
import copy
import getpass
import hashlib
import html
import json
import os
import random
import re
import secrets
import socket
import statistics
import sys
import threading
import time
import traceback
import uuid
import warnings
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
try:
    from math import comb
except ImportError:
    def comb(n: int, k: int) -> int:
        if k < 0 or k > n: return 0
        if k == 0 or k == n: return 1
        k = min(k, n - k)
        c = 1
        for i in range(1, k + 1):
            c = c * (n - k + i) // i
        return c
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import (
    parse_qs, quote, urljoin, urlparse, urlunparse, urlencode,
)
import urllib.parse

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    import urllib3
    urllib3.disable_warnings()
except ImportError:
    print("[FATAL] 'requests' required: pip install requests")
    sys.exit(1)

try:
    from bs4 import BeautifulSoup
    _BS4_OK = True
except ImportError:
    _BS4_OK = False

warnings.filterwarnings("ignore")


# --- cross-module imports (auto-wired) ---

# --- restored module-level constants (auto-wired) ---
_TOKEN_FIELD_NAMES    = {
    "csrf_token","csrftoken","_token","csrf","authenticity_token",
    "x-csrf-token","__requestverificationtoken","xsrf-token",
    "_csrf","csrfmiddlewaretoken","csrf-token",
}

# --- ported from XSRFProbe (xsrfprobe/files/paramlist.py, xsrfprobe/modules/Token.py) ---
# https://github.com/0xInfection/XSRFProbe -- integrated per MIGRATION_NOTES.md
# "Still open" item: XSRFProbe's word-boundary token-name matching covers far
# more framework-specific field names than _TOKEN_FIELD_NAMES above, and
# (for the generic low-confidence names) gates on the field's VALUE looking
# like a real token rather than just its name, which _TOKEN_FIELD_NAMES'S
# plain `name in ep.params` checks could not do at all.

# High-confidence: framework-specific or explicitly CSRF-related. A name
# match alone is strong evidence, accepted regardless of the field's value.
_HIGH_CONFIDENCE_CSRF_NAMES = (
    "CSRFName", "CSRFToken", "csrf_token", "anticsrf",
    "__RequestVerificationToken", "VerificationToken", "form_build_id",
    "nonce", "authenticity_token", "csrf_param", "TransientKey", "csrf",
    "AntiCSURF", "YII_CSRF_TOKEN", "yii_anticsrf", "[_token]",
    "_csrf_token", "csrfmiddlewaretoken", "ccm_token", "XOOPS_TOKEN_REQUEST",
    "_csrf",
)

# Low-confidence / generic names that also legitimately name many non-CSRF
# fields (search hashes, API keys, boolean flags). A match here is only
# treated as a token when the value also looks like one (_looks_like_token_value).
_LOW_CONFIDENCE_CSRF_NAMES = ("token", "auth", "hash", "secret", "verify")

# Operator-supplied field names (ScanConfig.token_field_names), registered at
# runtime via register_custom_token_names() so a site's non-standard token
# field gets the same word-boundary + high-confidence treatment as the
# built-in names above, instead of only ever landing in the plain-membership
# _TOKEN_FIELD_NAMES fallback set.
_CUSTOM_CSRF_NAMES: List[str] = []


def register_custom_token_names(names: Any) -> None:
    """Register additional high-confidence CSRF field names (operator-
    supplied via ScanConfig.token_field_names). Idempotent: re-registering
    the same name is a no-op."""
    for n in names or []:
        n = (n or "").strip()
        if n and n not in _CUSTOM_CSRF_NAMES:
            _CUSTOM_CSRF_NAMES.append(n)

# Minimum length for a generic-named field's value to be considered a real
# anti-CSRF token; below this it's almost certainly a flag or a short id.
_TOKEN_VALUE_MIN_LENGTH = 16


def _is_csrf_name_match(csrf_name: str, param_name: str) -> bool:
    """
    True if csrf_name appears as a word-boundary segment of param_name.
    e.g. 'auth' matches 'auth_token' or 'csrf-auth' but NOT 'webauthn'.
    """
    pattern = r'(?:^|[\-_\[\].])' + re.escape(csrf_name) + r'(?:$|[\-_\[\].])'
    return bool(re.search(pattern, param_name, re.I))


def _looks_like_token_value(value: Any) -> bool:
    """
    Heuristic: does *value* look like a genuine anti-CSRF token rather than a
    flag ("on"/"1"), a short id, or a dictionary word? Gates the generic
    low-confidence field names so they aren't misclassified on name alone.
    """
    if value is None:
        return False
    v = str(value).strip()
    if len(v) < _TOKEN_VALUE_MIN_LENGTH:
        return False
    has_digit = any(c.isdigit() for c in v)
    has_alpha = any(c.isalpha() for c in v)
    distinct = len(set(v))
    return (has_digit and has_alpha) or distinct >= 12


def is_csrf_field(name: str, value: Any = None) -> bool:
    """Decide whether a (name, value) pair is an anti-CSRF token field."""
    if any(_is_csrf_name_match(n, name) for n in _HIGH_CONFIDENCE_CSRF_NAMES):
        return True
    if _CUSTOM_CSRF_NAMES and any(_is_csrf_name_match(n, name) for n in _CUSTOM_CSRF_NAMES):
        return True
    if any(_is_csrf_name_match(n, name) for n in _LOW_CONFIDENCE_CSRF_NAMES):
        return _looks_like_token_value(value)
    return False


def _find_token_param_name(params: Optional[List[str]]) -> str:
    """
    Word-boundary scan of a bare parameter-name list (no values available,
    e.g. passive mode or a synthetic fallback baseline) for a likely CSRF
    token field. High-confidence names match unconditionally; low-confidence
    generic names (token/auth/hash/...) match too here since there's no
    value to gate on in this no-response path -- same permissive intent as
    the exact-match check this replaces, just with wider name coverage.
    Returns the matched param name, or "" if none matched.
    """
    if not params:
        return ""
    for p in params:
        if any(_is_csrf_name_match(n, p) for n in _HIGH_CONFIDENCE_CSRF_NAMES):
            return p
    if _CUSTOM_CSRF_NAMES:
        for p in params:
            if any(_is_csrf_name_match(n, p) for n in _CUSTOM_CSRF_NAMES):
                return p
    for p in params:
        if any(_is_csrf_name_match(n, p) for n in _LOW_CONFIDENCE_CSRF_NAMES):
            return p
    return ""

# NOTE: HTTPClient is referenced here only in quoted/annotation position
# (constructor type hints); importing it for real would create a circular
# import with core.http_client (which instantiates CSRFTokenManager from
# this module). Safe to omit at runtime under `from __future__ import annotations`.
from crossforge.core.logging_utils import warn
from crossforge.core.models import CSRFBaseline, CookieAnalysis, Endpoint, ScanConfig, TokenAnalysis, TokenRotationPolicy, TokenScope, VolatilityClass
from crossforge.core.utils import _body_hash
from crossforge.engines.analysis.confidence_engine import VolatilityClassifier
from crossforge.engines.analysis.cookie_policy_analyzer import _analyse_cookies, _classify_response
from crossforge.core.hashing import SemanticStateHasher

def _extract_tokens(response: requests.Response) -> TokenAnalysis:
    text = response.text or ""

    # Hidden fields -- parsed via BeautifulSoup (handles both name-before-value
    # and value-before-name attribute orderings, the latter common with
    # server-side templating) and matched with XSRFProbe's word-boundary
    # is_csrf_field(), which covers far more framework-specific field names
    # than the fixed _TOKEN_FIELD_NAMES set and gates generic names (token/
    # auth/hash/secret/verify) on the value actually looking like a token.
    if _BS4_OK:
        try:
            soup = BeautifulSoup(text, "html.parser")
            for tag in soup.find_all("input", attrs={"name": True}):
                field_name = str(tag.get("name") or "")
                value = tag.get("value")
                if isinstance(value, list):
                    value = " ".join(str(v) for v in value)
                if value is None or not field_name:
                    continue
                if is_csrf_field(field_name, value):
                    return TokenAnalysis(True, field_name, "hidden_field", str(value))
        except Exception:
            pass
    else:
        # Fallback when bs4 is unavailable: the original fixed-name regex scan.
        for name in _TOKEN_FIELD_NAMES:
            pat = rf'<input[^>]+name=["\']?{re.escape(name)}["\']?[^>]*value=["\']([^"\']+)["\']'
            m = re.search(pat, text, re.I)
            if m:
                return TokenAnalysis(True, name, "hidden_field", m.group(1))

    # Response headers
    for h in ("X-CSRF-Token","X-XSRF-Token","CSRF-Token"):
        if h in response.headers:
            return TokenAnalysis(True, h, "header", response.headers[h])
    # JSON body
    ct = response.headers.get("content-type","")
    if "json" in ct:
        try:
            data = response.json()
            for k in data:
                if is_csrf_field(k, data[k]) or any(t in k.lower() for t in ("csrf","xsrf","token")):
                    return TokenAnalysis(True, k, "json_body", str(data[k]))
        except Exception:
            pass
    # Meta tags
    m = re.search(r'meta[^>]+name=["\']csrf-token["\'][^>]*content=["\']([^"\']+)["\']', text, re.I)
    if m:
        return TokenAnalysis(True, "X-CSRF-Token", "meta_tag", m.group(1))
    return TokenAnalysis(False)


class TokenEntropyAnalyzer:
    """
    Analyzes CSRF token quality using Shannon entropy and pattern detection.
    Low entropy → predictable token → easier to forge.
    """

    @staticmethod
    def shannon_entropy(token: str) -> float:
        """Calculate Shannon entropy in bits per character."""
        if not token: return 0.0
        freq: Dict[str, int] = {}
        for ch in token:
            freq[ch] = freq.get(ch, 0) + 1
        total = len(token)
        return -sum((c/total) * (c/total).bit_length() if c > 0 else 0
                    for c in freq.values())

    @classmethod
    def _shannon_correct(cls, token: str) -> float:
        """Correct Shannon entropy using log2."""
        import math
        if not token: return 0.0
        freq: Dict[str, int] = {}
        for ch in token: freq[ch] = freq.get(ch, 0) + 1
        total = len(token)
        return -sum((c/total) * math.log2(c/total) for c in freq.values() if c > 0)

    @classmethod
    def analyze(cls, token: str) -> Dict[str, Any]:
        """Full token quality analysis."""
        if not token:
            return {"entropy": 0.0, "quality": "EMPTY", "score": 0, "issues": ["token_empty"]}

        entropy  = cls._shannon_correct(token)
        length   = len(token)
        issues   = []
        score    = 10  # Start perfect, deduct

        # Entropy check
        if entropy < 2.0:
            issues.append("very_low_entropy"); score -= 4
        elif entropy < 3.5:
            issues.append("low_entropy"); score -= 2

        # Length check
        if length < 16:
            issues.append("token_too_short"); score -= 3
        elif length < 24:
            issues.append("token_slightly_short"); score -= 1

        # Pattern checks
        if re.match(r'^\d+$', token):
            issues.append("numeric_only"); score -= 3
        if re.match(r'^[a-f0-9]+$', token, re.I) and length < 32:
            issues.append("short_hex_predictable"); score -= 1
        # Sequential pattern
        chars = [ord(c) for c in token]
        diffs = [chars[i+1]-chars[i] for i in range(len(chars)-1)]
        if len(set(diffs)) <= 2:
            issues.append("sequential_pattern"); score -= 4

        quality = (
            "CRITICAL" if score <= 2 else
            "WEAK"     if score <= 5 else
            "MODERATE" if score <= 7 else
            "STRONG"
        )
        return {
            "entropy":   round(entropy, 3),
            "length":    length,
            "quality":   quality,
            "score":     max(0, score),
            "issues":    issues,
        }


class TokenRotationAnalyzer:
    """
    Detects CSRF token rotation policy by collecting multiple samples.
    Policy detection feeds directly into technique selection priority.
    """

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def detect_policy(
        self, ep: "Endpoint", n_samples: int = 5
    ) -> Tuple[TokenRotationPolicy, Dict[str, Any]]:
        """
        Collect n_samples tokens from the endpoint and classify rotation policy.
        """
        tokens: List[str] = []
        for _ in range(n_samples):
            try:
                resp = self._client.get(ep.url, pool="tier0")
                if resp:
                    ti = _extract_tokens(resp)
                    if ti.present and ti.value:
                        tokens.append(ti.value)
                time.sleep(0.08)
            except Exception:
                pass

        if not tokens:
            return TokenRotationPolicy.UNKNOWN, {"tokens_found": 0}

        unique = list(dict.fromkeys(tokens))  # preserve order, dedup
        n      = len(tokens)
        u      = len(unique)

        if u == n:
            policy = TokenRotationPolicy.PER_REQUEST
        elif u == 1:
            policy = TokenRotationPolicy.STATIC
        elif u <= max(2, n // 4):
            policy = TokenRotationPolicy.ON_LOGIN
        else:
            policy = TokenRotationPolicy.PER_SESSION

        entropy_scores = [TokenEntropyAnalyzer.analyze(t) for t in unique[:3]]
        avg_entropy    = sum(e["entropy"] for e in entropy_scores) / len(entropy_scores) if entropy_scores else 0

        return policy, {
            "tokens_found":   n,
            "unique_tokens":  u,
            "avg_entropy":    round(avg_entropy, 3),
            "entropy_detail": entropy_scores[:1],
            "sample_lengths": [len(t) for t in unique[:3]],
        }


class TokenScopeAnalyzer:
    """
    Determines whether CSRF tokens are globally reusable or scoped to a
    specific endpoint/action/session.
    """

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def analyze_scope(
        self, source_ep: "Endpoint", target_eps: List["Endpoint"],
        source_token: str,
    ) -> Tuple[TokenScope, Dict]:
        """
        Try source_token against target_eps.
        Returns scope classification + details.
        """
        if not source_token or not target_eps:
            return TokenScope.UNKNOWN, {}

        accepted_on: List[str] = []
        rejected_on: List[str] = []

        for ep in target_eps[:5]:  # Cap at 5 to avoid budget drain
            if ep.url == source_ep.url: continue
            try:
                data  = dict(ep.default_data or {p: "test_scope" for p in ep.params[:3]})
                # Inject token from source endpoint
                for field in ("csrf_token","csrfmiddlewaretoken","_token","authenticity_token"):
                    data[field] = source_token
                resp = self._client.request(ep.method, ep.url, data=data, pool="tier0")
                if resp and resp.status_code not in (403, 401, 400):
                    accepted_on.append(ep.url)
                else:
                    rejected_on.append(ep.url)
            except Exception:
                pass

        total  = len(accepted_on) + len(rejected_on)
        if total == 0:
            return TokenScope.UNKNOWN, {}

        accept_rate = len(accepted_on) / total

        if accept_rate >= 0.8:
            scope = TokenScope.GLOBAL
        elif accept_rate >= 0.4:
            scope = TokenScope.PER_SESSION
        elif accept_rate >= 0.1:
            scope = TokenScope.PER_ENDPOINT
        else:
            scope = TokenScope.PER_ACTION

        return scope, {
            "accepted_on":   accepted_on[:3],
            "rejected_on":   rejected_on[:3],
            "accept_rate":   round(accept_rate, 3),
            "endpoints_tested": total,
        }


class CSRFTokenManager:
    """Tracks and rotates CSRF tokens across requests — mirrors LDAPi's CSRFTokenManager."""
    def __init__(self):
        self._tokens: Dict[str, str] = {}
        self._lock   = threading.Lock()

    def update_from_html(self, html: str) -> None:
        if not html: return
        with self._lock:
            for name in ["csrf_token","csrftoken","_csrf","authenticity_token",
                         "csrfmiddlewaretoken","__RequestVerificationToken","_token"]:
                m = re.search(
                    rf'name=["\']?{re.escape(name)}["\']?[^>]*value=["\']([^"\']+)["\']',
                    html, re.I)
                if not m:
                    m = re.search(
                        rf'value=["\']([^"\']+)["\'][^>]*name=["\']?{re.escape(name)}["\']?',
                        html, re.I)
                if m:
                    self._tokens[name] = m.group(1)
            m = re.search(r'meta[^>]+name=["\']csrf-token["\'][^>]*content=["\']([^"\']+)["\']', html, re.I)
            if m: self._tokens["X-CSRF-Token"] = m.group(1)

    def get(self) -> Dict[str, str]:
        with self._lock: return dict(self._tokens)

    def fresh_token_for(self, url: str, session: requests.Session,
                        timeout: int = 10) -> Optional[str]:
        """Fetch a fresh token by re-GETting the page — for token-rotation strategies."""
        try:
            r = session.get(url, timeout=timeout, verify=False, allow_redirects=True)
            self.update_from_html(r.text or "")
            toks = self.get()
            return next(iter(toks.values()), None)
        except Exception:
            return None


class CSRFBaselineCollector:
    """
    Collects N baseline samples, classifies volatility, extracts token and cookie info.
    Mirrors LDAPi's BaselineCollector with CSRF-specific additions.
    """
    _SAMPLES_INITIAL  = 3
    _SAMPLES_UNSTABLE = 6

    def __init__(self, client: HTTPClient, cfg: ScanConfig):
        self._client = client
        self._cfg    = cfg

    def _send(self, ep: Endpoint) -> Optional[requests.Response]:
        data = dict(ep.default_data) if ep.default_data else {}
        if not data and ep.params:
            data = {p: f"testval{random.randint(1000,9999)}" for p in ep.params}
        
        # Exponential backoff retry logic: 3 attempts
        for attempt in range(3):
            try:
                if ep.method.upper() == "GET":
                    resp = self._client.get(ep.url, params=data)
                else:
                    resp = self._client.post(ep.url, data=data, pool="tier0")
                if resp is not None and resp.status_code < 500:
                    return resp
            except Exception:
                pass
            time.sleep(0.1 * (2 ** attempt))
        return None

    def collect(self, ep: Endpoint) -> Optional[CSRFBaseline]:
        if self._cfg.passive_validation_mode:
            token_field = _find_token_param_name(ep.params)
            has_token = bool(token_field)
            ta = TokenAnalysis(present=has_token, field_name=token_field, value="passive_test_val", source="param")
            cookie_analysis_list = []
            if self._cfg.cookies:
                for k in self._cfg.cookies:
                    cookie_analysis_list.append(CookieAnalysis(
                        name=k,
                        samesite="Lax" if self._cfg.samesite_lax_test else None,
                        secure=True, http_only=True, domain=None
                    ))
            return CSRFBaseline(
                status=200,
                body="",
                body_len=0,
                body_hash=_body_hash(""),
                norm_body_hash=_body_hash(""),
                has_form=not ep.url.endswith(".json") and "api" not in ep.url.lower(),
                final_url=ep.url,
                cookies=set(),
                response_class="JSON_API" if ("api" in ep.url.lower() or "rest" in ep.url.lower()) else "FORM",
                volatility=VolatilityClass.STATIC,
                diff_threshold=0.06,
                bool_threshold=0.10,
                samples=[0.1],
                len_samples=[0],
                unstable=False,
                replay_data={},
                token_analysis=ta,
                cookie_analysis=cookie_analysis_list
            )

        samples:   List[requests.Response] = []
        timings:   List[float]             = []
        lengths:   List[int]               = []
        is_json_api = bool(re.search(r"/api/|/rest/|/graphql", ep.url, re.I))

        for _ in range(self._SAMPLES_INITIAL):
            t0   = time.monotonic()
            resp = self._send(ep)
            el   = time.monotonic() - t0
            if resp:
                timings.append(el); lengths.append(len(resp.text or ""))
                samples.append(resp)
            elif is_json_api:
                # For JSON APIs, 401/403 is still a valid baseline — not an error
                try:
                    r2 = self._client.get(ep.url, pool="tier0")
                    if r2 is not None:
                        timings.append(el); lengths.append(len(r2.text or ""))
                        samples.append(r2)
                except Exception:
                    pass
            time.sleep(0.08)

        vol, diff_thr, bool_thr = VolatilityClassifier.classify(lengths)
        if vol == VolatilityClass.UNSTABLE:
            for _ in range(3):
                resp = self._send(ep)
                if resp:
                    timings.append(0.5); lengths.append(len(resp.text or ""))
                    samples.append(resp)

        # For JSON APIs: create a minimal baseline even with 0 form-responses
        if not samples and is_json_api:
            try:
                r = self._client.get(ep.url, pool="tier0")
                if r is not None:
                    samples = [r]
                    timings = [0.5]
                    lengths = [len(r.text or "")]
                    vol, diff_thr, bool_thr = VolatilityClassifier.classify(lengths)
            except Exception:
                pass

        if not samples:
            warn(f"[Baseline] No samples could be collected for {ep.url[:55]} — using synthetic fallback baseline.")
            token_field = _find_token_param_name(ep.params)
            has_token = bool(token_field)
            ta = TokenAnalysis(present=has_token, field_name=token_field, value="synthetic_fallback_val", source="param")
            cookie_analysis_list = []
            if self._cfg.cookies:
                for k in self._cfg.cookies:
                    cookie_analysis_list.append(CookieAnalysis(
                        name=k,
                        samesite="Lax" if self._cfg.samesite_lax_test else None,
                        secure=True, http_only=True, domain=None
                    ))
            return CSRFBaseline(
                status=200,
                body="",
                body_len=0,
                body_hash=_body_hash(""),
                norm_body_hash=_body_hash(""),
                has_form=not ep.url.endswith(".json") and "api" not in ep.url.lower(),
                final_url=ep.url,
                cookies=set(),
                response_class="JSON_API" if ("api" in ep.url.lower() or "rest" in ep.url.lower()) else "FORM",
                volatility=VolatilityClass.STATIC,
                diff_threshold=0.20,
                bool_threshold=0.20,
                samples=[0.1],
                len_samples=[0],
                unstable=False,
                replay_data={},
                token_analysis=ta,
                cookie_analysis=cookie_analysis_list
            )

        med_len = sorted(lengths)[len(lengths)//2]
        last    = min(samples, key=lambda r: abs(len(r.text or "") - med_len))
        body    = last.text or ""

        # For JSON APIs: detect token in JSON body (not just HTML forms)
        token_info  = _extract_tokens(last)
        if is_json_api and not token_info.present:
            # Check JSON response for token fields
            try:
                jdata = json.loads(body)
                for key in ("csrfToken", "csrf_token", "xsrf_token", "_token", "token"):
                    if isinstance(jdata, dict) and key in jdata:
                        token_info = TokenAnalysis(
                            present=True, field_name=key,
                            value=str(jdata[key])[:64], source="json_body")
                        break
            except Exception:
                pass

        cookie_info = _analyse_cookies(last)

        # Fix 14: use a named stub instead of a fragile anonymous type() class
        class _BaselineStub:
            has_form = bool(re.search(r"<form[\s>]", body, re.I))
            cookies:  Set[str] = set()
        resp_class = _classify_response(last, _BaselineStub())

        # For JSON endpoints with no form, still mark as state-changing
        # so they pass the T0 qualify check
        if is_json_api and resp_class == "STATIC":
            resp_class = "AUTH_REQUIRED" if last.status_code in (401, 403) else "JSON_API"

        return CSRFBaseline(
            status          = last.status_code,
            body            = body,
            body_len        = len(body),
            # v3.0: use SemanticStateHasher for idempotency (ignores timestamps/nonces)
            body_hash       = SemanticStateHasher.hash_html(body),
            norm_body_hash  = SemanticStateHasher.hash_html(body),
            has_form        = bool(re.search(r"<form[\s>]", body, re.I)),
            final_url       = last.url,
            cookies         = {c.name for c in last.cookies},
            response_class  = resp_class,
            volatility      = vol,
            # v3.0: HIGHLY_DYNAMIC raises threshold — but NEVER skips CSRF testing
            diff_threshold  = diff_thr,
            bool_threshold  = bool_thr,
            samples         = timings,
            len_samples     = lengths,
            # v3.0: true idempotency uses semantic hashes, not raw length variance
            unstable        = not VolatilityClassifier.is_truly_idempotent(
                                  [SemanticStateHasher.hash_html(r.text or "")
                                   for r in samples[:5]]),
            replay_data     = dict(ep.default_data),
            token_analysis  = token_info,
            cookie_analysis = cookie_info,
        )
