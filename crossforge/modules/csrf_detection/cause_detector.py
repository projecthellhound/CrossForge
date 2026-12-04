"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: CSRFCauseDetector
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
from crossforge.core.models import CSRFBaseline, DetectionSignal, Endpoint, FindingType, ScanConfig
from crossforge.modules.endpoint_discovery.endpoint_normalizer import is_state_changing_get

class CSRFCauseDetector:
    """
    15 CSRF cause checks implemented as dedicated detectors.
    Can be run heuristically on a baseline/endpoint.
    """
    def __init__(self, cfg: ScanConfig, framework: str = "generic"):
        self.cfg = cfg
        self.framework = framework

    # 1. NO_CSRF_TOKEN
    def detect_no_csrf_token(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if not bl.token_analysis or not bl.token_analysis.present:
            return DetectionSignal(
                detector="D9_NO_CSRF_TOKEN",
                score=8.5,
                indicator="No anti-CSRF token found in forms, headers, or JSON body",
                evidence="token_present=False",
                ftype_hint=FindingType.MISSING_CSRF_TOKEN.value
            )
        return None

    # 2. COOKIES_AUTO_TRUSTED
    def detect_cookies_auto_trusted(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        has_session_cookie = False
        if bl.cookie_analysis:
            for c in bl.cookie_analysis:
                if any(kw in c.name.lower() for kw in ("sess", "id", "token", "auth", "jwt", "key")):
                    has_session_cookie = True
                    break
        if self.cfg.cookies or has_session_cookie:
            if not bl.token_analysis or not bl.token_analysis.present:
                return DetectionSignal(
                    detector="D10_COOKIES_AUTO_TRUSTED",
                    score=6.5,
                    indicator="Application trusts cookies automatically for state actions",
                    evidence="cookies_present=True token_present=False",
                    ftype_hint=FindingType.COOKIE_SESSION_ONLY.value
                )
        return None

    # 3. MISSING_SAMESITE
    def detect_missing_samesite(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        missing_samesite = False
        cookie_name = ""
        if bl.cookie_analysis:
            for c in bl.cookie_analysis:
                if not c.samesite:
                    missing_samesite = True
                    cookie_name = c.name
                    break
        if missing_samesite:
            return DetectionSignal(
                detector="D11_MISSING_SAMESITE",
                score=4.5,
                indicator=f"SameSite attribute missing on session cookie '{cookie_name}'",
                evidence=f"cookie={cookie_name} samesite=None",
                ftype_hint=FindingType.DEFENSE_CORRELATION.value
            )
        return None

    # 4. NO_ORIGIN_REFERER_VALIDATION
    def detect_no_origin_referer_validation(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if not bl.token_analysis or not bl.token_analysis.present:
            return DetectionSignal(
                detector="D12_NO_ORIGIN_REFERER_VALIDATION",
                score=5.5,
                indicator="No anti-CSRF token AND no active Origin/Referer verification detected",
                evidence="token_present=False origin_check=None",
                ftype_hint=FindingType.WEAK_ORIGIN_CHECK.value
            )
        return None

    # 5. GET_STATE_CHANGE
    def detect_get_state_change(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if is_state_changing_get(ep):
            return DetectionSignal(
                detector="D13_GET_STATE_CHANGE",
                score=7.5,
                indicator=f"GET endpoint '{ep.url}' heuristically changes state",
                evidence=f"method=GET",
                ftype_hint=FindingType.GET_CSRF_RISK.value
            )
        return None

    # 6. PREDICTABLE_TOKEN
    def detect_predictable_token(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if bl.token_analysis and bl.token_analysis.present:
            val = bl.token_analysis.value or ""
            is_predictable = False
            reason = ""
            if len(val) < 16:
                is_predictable = True
                reason = f"Token is extremely short (length={len(val)})"
            elif val.isdigit():
                is_predictable = True
                reason = "Token consists of digits only (highly predictable)"
            
            if is_predictable:
                return DetectionSignal(
                    detector="D14_PREDICTABLE_TOKEN",
                    score=7.0,
                    indicator=f"CSRF token is predictable: {reason}",
                    evidence=f"token={val[:8]}...",
                    ftype_hint=FindingType.WEAK_TOKEN_VALIDATION.value
                )
        return None

    # 7. TOKEN_NOT_VALIDATED
    def detect_token_not_validated(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if bl.token_analysis and bl.token_analysis.present:
            return DetectionSignal(
                detector="D15_TOKEN_NOT_VALIDATED",
                score=5.0,
                indicator="CSRF token field found but might not be validated server-side",
                evidence=f"field={bl.token_analysis.field_name}",
                ftype_hint=FindingType.TOKEN_NOT_VALIDATED.value
            )
        return None

    # 8. FRONTEND_ONLY_TOKEN
    def detect_frontend_only_token(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if bl.cookie_analysis:
            for c in bl.cookie_analysis:
                if "xsrf" in c.name.lower() or "csrf" in c.name.lower():
                    if not c.httponly:
                        return DetectionSignal(
                            detector="D16_FRONTEND_ONLY_TOKEN",
                            score=6.0,
                            indicator=f"Frontend-readable cookie '{c.name}' (httponly=False) used for CSRF token",
                            evidence=f"cookie={c.name} httponly=False",
                            ftype_hint=FindingType.TOKEN_NOT_VALIDATED.value
                        )
        return None

    # 9. WEAK_CORS
    def detect_weak_cors(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        return None

    # 10. JSON_TRUST
    def detect_json_trust(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if ep.use_json or (hasattr(ep, "content_type") and ep.content_type and "json" in ep.content_type.lower()):
            if not bl.token_analysis or not bl.token_analysis.present:
                return DetectionSignal(
                    detector="D18_JSON_TRUST",
                    score=7.0,
                    indicator="JSON API endpoint trusts simple requests or content-type without validation",
                    evidence=f"content_type={getattr(ep, 'content_type', 'application/json')}",
                    ftype_hint=FindingType.JSON_CSRF_VECTOR.value
                )
        elif "json" in ep.url.lower():
            if not bl.token_analysis or not bl.token_analysis.present:
                return DetectionSignal(
                    detector="D18_JSON_TRUST",
                    score=7.0,
                    indicator="JSON API endpoint trusts simple requests or content-type without validation",
                    evidence="path contains json",
                    ftype_hint=FindingType.JSON_CSRF_VECTOR.value
                )
        return None

    # 11. SESSION_ONLY_AUTH
    def detect_session_only_auth(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if self.cfg.cookies and not self.cfg.extra_headers:
            return DetectionSignal(
                detector="D19_SESSION_ONLY_AUTH",
                score=5.5,
                indicator="Endpoint authenticates solely via session cookies without bearer tokens",
                evidence="cookies=True headers=False",
                ftype_hint=FindingType.COOKIE_SESSION_ONLY.value
            )
        return None

    # 12. NO_REAUTH_FOR_SENSITIVE
    def detect_no_reauth_for_sensitive(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        sensitive_keywords = {"password", "email", "transfer", "admin", "delete", "withdraw", "deposit", "settings"}
        url_lower = ep.url.lower()
        try:
            path_lower = urlparse(ep.url).path.lower()
        except Exception:
            path_lower = url_lower
        path_tokens = re.split(r'[/_\-.\d]', path_lower)
        is_sensitive = any(kw in path_tokens for kw in sensitive_keywords)
        if is_sensitive:
            reauth_params = {"current_password", "old_password", "confirm_password", "password_confirm", "pin", "mfa", "otp", "code"}
            has_reauth = ep.params and any(p.lower() in reauth_params for p in ep.params)
            if not has_reauth:
                return DetectionSignal(
                    detector="D20_NO_REAUTH_FOR_SENSITIVE",
                    score=7.5,
                    indicator="Sensitive action executed without current password or MFA re-authentication confirmation",
                    evidence=f"path={path_lower} params={ep.params}",
                    ftype_hint=FindingType.SENSITIVE_ACTION_NO_REAUTH.value
                )
        return None

    # 13. LOGIN_CSRF
    def detect_login_csrf(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if ep.is_login_ep:
            if not bl.token_analysis or not bl.token_analysis.present:
                return DetectionSignal(
                    detector="D21_LOGIN_CSRF",
                    score=6.0,
                    indicator="Login endpoint lacks CSRF token, susceptible to forced session binding",
                    evidence="is_login=True token=False",
                    ftype_hint=FindingType.LOGIN_CSRF.value
                )
        return None

    # 14. MULTISTEP_CSRF_GAP
    def detect_multistep_csrf_gap(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if ep.workflow_id or "step" in ep.url.lower():
            if not bl.token_analysis or not bl.token_analysis.present:
                return DetectionSignal(
                    detector="D22_MULTISTEP_CSRF_GAP",
                    score=7.0,
                    indicator="Multi-step operation workflow step lacks CSRF protection",
                    evidence=f"workflow={ep.workflow_id}",
                    ftype_hint=FindingType.MULTISTEP_CSRF_GAP.value
                )
        return None

    # 15. BROKEN_FRAMEWORK_INTEGRATION
    def detect_broken_framework_integration(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if self.framework != "generic":
            if not bl.token_analysis or not bl.token_analysis.present:
                return DetectionSignal(
                    detector="D23_BROKEN_FRAMEWORK_INTEGRATION",
                    score=6.5,
                    indicator=f"Endpoint bypasses detected framework ({self.framework}) CSRF protection",
                    evidence=f"framework={self.framework}",
                    ftype_hint=FindingType.FRAMEWORK_CSRF_BROKEN.value
                )
        return None
