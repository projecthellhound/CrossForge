"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: FrameworkDetector, FrameworkDetectionEngineV2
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
from crossforge.core.models import FrameworkProfile

class FrameworkDetector:
    """Detect backend framework from HTTP response — mirrors LDAPi's FrameworkDetector."""
    _SIGS: List[Tuple[str, str, re.Pattern]] = [
        ("django",  "body",   re.compile(r"csrfmiddlewaretoken|django", re.I)),
        ("rails",   "body",   re.compile(r"authenticity_token|rails", re.I)),
        ("spring",  "header", re.compile(r"X-Application-Context|Spring-Boot|spring-security", re.I)),
        ("spring",  "body",   re.compile(r"org\.springframework|Whitelabel Error", re.I)),
        ("laravel", "body",   re.compile(r"_token|laravel", re.I)),
        ("laravel", "cookie", re.compile(r"XSRF-TOKEN|laravel_session", re.I)),
        ("express", "header", re.compile(r"X-Powered-By:\s*Express", re.I)),
        ("aspnet",  "body",   re.compile(r"__RequestVerificationToken|ASP\.NET", re.I)),
        ("aspnet",  "header", re.compile(r"X-Powered-By:\s*ASP\.NET", re.I)),
        ("flask",   "body",   re.compile(r"Werkzeug|Flask", re.I)),
        ("angular", "cookie", re.compile(r"XSRF-TOKEN", re.I)),
        ("php",     "header", re.compile(r"X-Powered-By:\s*PHP", re.I)),
    ]

    @classmethod
    def detect(cls, resp: requests.Response) -> Tuple[str, int]:
        scores: Dict[str, int] = defaultdict(int)
        hdrs = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        body = (resp.text or "")[:5000]
        ckv  = "; ".join(f"{k}={v}" for k, v in resp.cookies.items())
        for fw, src, pat in cls._SIGS:
            tgt = {"header": hdrs, "body": body, "cookie": ckv}.get(src, "")
            if pat.search(tgt):
                scores[fw] += 1
        if not scores: return "generic", 0
        top = max(scores, key=scores.get)
        return top, min(scores[top] * 35, 100)


class FrameworkDetectionEngineV2:
    """
    v2.0 enhanced framework detection with confidence scoring (0.0–1.0),
    CVE catalog for detected framework version, and protection defaults.
    """

    _CVE_CATALOG: Dict[str, List[str]] = {
        "django": [
            "CVE-2021-33203: CSRF token not rotated on login (Django < 3.2)",
            "CVE-2022-28346: SQL injection via QuerySet.annotate (unrelated but worth noting)",
            "Django < 3.0: CSRF middleware bypass via null bytes in session keys",
            "SameSite=Lax default since Django 3.1 — insufficient for API-first apps",
        ],
        "rails": [
            "CVE-2022-23517: ReDoS in Action Dispatch (Rails < 7.0.4)",
            "Rails: protect_from_forgery :with => :null_session is dangerous",
            "Rails API mode: CSRF disabled by default — explicit re-enable required",
            "Rails < 6.1: token comparison uses == (timing oracle) not secure_compare",
        ],
        "laravel": [
            "Laravel: VerifyCsrfToken can be excluded per-route — review exceptions",
            "CVE-2021-43503: Mass assignment in Eloquent (unrelated but systemic)",
            "Laravel Sanctum: SPA tokens rely on SameSite cookies — verify config",
        ],
        "spring": [
            "Spring Security < 5.8: CSRF disabled by default for REST APIs",
            "Spring: csrf().disable() in SecurityConfig = complete CSRF removal",
            "CVE-2018-1258: Spring Security ignores method-level security for CSRF",
        ],
        "express": [
            "Express: no built-in CSRF — csurf deprecated since 2023",
            "Express: csrf-csrf package is the recommended replacement",
            "CORS misconfiguration + missing CSRF = exploitable in SPA apps",
        ],
        "asp.net": [
            "ASP.NET: __RequestVerificationToken in viewstate but not REST endpoints",
            "CVE-2023-36557: ASP.NET Core CSRF bypass via CORS misconfiguration",
            "WebAPI endpoints exclude CSRF by default — add [ValidateAntiForgeryToken]",
        ],
        "flask": [
            "Flask: no built-in CSRF — Flask-WTF required",
            "Flask-Login: no CSRF on auth endpoints without explicit FlaskForm",
        ],
    }

    _PROTECTION_DEFAULTS: Dict[str, Dict] = {
        "django":  {"samesite_default": "Lax", "token_validation": "middleware",
                    "csrf_field": "csrfmiddlewaretoken", "token_per_request": True},
        "rails":   {"samesite_default": "Lax", "token_validation": "controller_concern",
                    "csrf_field": "authenticity_token", "token_per_request": False},
        "laravel": {"samesite_default": "Lax", "token_validation": "middleware",
                    "csrf_field": "_token", "token_per_request": False},
        "spring":  {"samesite_default": "None", "token_validation": "security_filter",
                    "csrf_field": "_csrf", "token_per_request": False},
        "express": {"samesite_default": "None", "token_validation": "custom",
                    "csrf_field": "_csrf", "token_per_request": False},
        "asp.net": {"samesite_default": "Strict", "token_validation": "antiforgery",
                    "csrf_field": "__RequestVerificationToken", "token_per_request": True},
        "flask":   {"samesite_default": "Lax", "token_validation": "flask_wtf",
                    "csrf_field": "csrf_token", "token_per_request": True},
    }

    # Signature database: (header/cookie/html_pattern, weight, framework)
    _SIGNATURES: List[Tuple[str, str, float, str]] = [
        ("header", "x-powered-by: django",         0.95, "django"),
        ("header", "x-powered-by: rails",           0.95, "rails"),
        ("header", "x-powered-by: php",             0.60, "php"),
        ("header", "x-aspnet-version",              0.92, "asp.net"),
        ("header", "x-aspnetmvc-version",           0.95, "asp.net"),
        ("header", "x-runtime",                     0.70, "rails"),
        ("cookie", "csrftoken",                     0.85, "django"),
        ("cookie", "csrfmiddlewaretoken",           0.92, "django"),
        ("cookie", "authenticity_token",            0.88, "rails"),
        ("cookie", "xsrf-token",                    0.75, "laravel"),
        ("cookie", "laravel_session",               0.92, "laravel"),
        ("cookie", "aspnet_sessionid",              0.90, "asp.net"),
        ("cookie", ".aspxauth",                     0.92, "asp.net"),
        ("cookie", "jsessionid",                    0.80, "spring"),
        ("cookie", "connect.sid",                   0.82, "express"),
        ("html",   "csrfmiddlewaretoken",           0.90, "django"),
        ("html",   "authenticity_token",            0.88, "rails"),
        ("html",   "__requestverificationtoken",    0.92, "asp.net"),
        ("html",   "__viewstate",                   0.88, "asp.net"),
        ("html",   "_token",                        0.75, "laravel"),
        ("html",   "laravel",                       0.60, "laravel"),
        ("html",   "flask",                         0.55, "flask"),
        ("html",   "thymeleaf",                     0.70, "spring"),
        ("html",   "ng-version",                    0.65, "angular"),
        ("html",   "__next_f",                      0.65, "nextjs"),
    ]

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def detect(self, responses: List[requests.Response]) -> FrameworkProfile:
        """Multi-signal framework detection with confidence scoring."""
        scores: Dict[str, float] = defaultdict(float)
        votes:  Dict[str, int]   = defaultdict(int)

        for resp in responses:
            if not resp: continue
            hdrs   = {k.lower(): v.lower() for k, v in resp.headers.items()}
            body   = (resp.text or "").lower()[:10000]
            cookies= {c.name.lower(): c.value.lower() for c in resp.cookies}

            for (sig_type, pattern, weight, fw) in self._SIGNATURES:
                hit = False
                if sig_type == "header":
                    k, _, v = pattern.partition(": ")
                    if v:
                        hit = k in hdrs and v in hdrs.get(k, "")
                    else:
                        hit = k in hdrs
                elif sig_type == "cookie":
                    hit = any(pattern in cn for cn in cookies)
                elif sig_type == "html":
                    hit = pattern in body
                if hit:
                    scores[fw] += weight
                    votes[fw]  += 1

        if not scores:
            return FrameworkProfile(detected="generic", confidence=0.0)

        best_fw   = max(scores, key=lambda k: scores[k])
        raw_score = scores[best_fw]
        # Normalize confidence: 3+ votes + high raw score = high confidence
        v         = votes[best_fw]
        confidence= min(0.98, (raw_score / 3.0) * (1.0 + (v - 1) * 0.1))

        # Version hint
        version_hint = ""
        for resp in responses:
            if not resp: continue
            for hdr in ("x-aspnet-version", "x-powered-by", "server", "x-runtime"):
                val = resp.headers.get(hdr, "")
                if val:
                    version_hint = val[:60]
                    break

        return FrameworkProfile(
            detected           = best_fw,
            confidence         = round(confidence, 3),
            version_hint       = version_hint,
            known_vulns        = self._CVE_CATALOG.get(best_fw, []),
            protection_defaults= self._PROTECTION_DEFAULTS.get(best_fw, {}),
            bypass_hints       = [],
        )
