"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: TokenEnforcementValidator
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
from crossforge.core.http_client import HTTPClient
from crossforge.core.utils import _random_token, sim_delta

class TokenEnforcementValidator:
    """
    Systematically proves whether the server actually validates CSRF tokens
    and SameSite policies — not just that the fields are present.

    For each state-changing endpoint:
      1. Submit a correct request (victim mode) → record response as "accepted baseline"
      2. Submit with invalid/empty/random token → if server accepts: token is decorative
      3. Submit with mismatched Origin/null → if server accepts: Origin check absent
      4. Check SameSite on session cookies: None/missing = browser-level protection absent

    Each check produces a ServerEnforcementResult with concrete before/after evidence.
    """

    @dataclass
    class ServerEnforcementResult:
        endpoint_url:       str
        token_field:        Optional[str]
        token_enforced:     bool            # False = token is decorative
        samesite_enforced:  bool            # False = browser protection absent
        origin_enforced:    bool            # False = Origin header not validated
        evidence:           Dict[str, Any]
        recommendations:    List[str]

    def __init__(self, client: HTTPClient, cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def validate(self, ep: "Endpoint",
                 baseline: "CSRFBaseline") -> "TokenEnforcementValidator.ServerEnforcementResult":
        token_field    = baseline.token_analysis.field_name if baseline.token_analysis else None
        token_enforced = True   # assume protected unless proven otherwise
        origin_enforced= True
        evidence: Dict[str, Any] = {}
        recs: List[str] = []

        if self._cfg.passive_validation_mode:
            has_token = baseline.token_analysis and baseline.token_analysis.present
            if not has_token:
                token_enforced = False
                evidence["token_enforced_heuristic"] = {
                    "verdict": "CSRF token is missing entirely from baseline parameters. Validation server-side is highly unlikely to be enforced.",
                }
                recs.append("Implement and validate anti-CSRF tokens server-side on all state-changing endpoints.")
            else:
                token_enforced = False
                evidence["token_enforced_heuristic"] = {
                    "verdict": "CSRF token field is present but active validation bypasses could not be confirmed passively.",
                }
                recs.append("Verify CSRF token validation depth using active session replay scanning.")

            origin_enforced = False
            evidence["origin_enforced_heuristic"] = {
                "verdict": "Origin header validation status could not be actively verified passively.",
            }
            recs.append("Ensure strict Origin/Referer header verification exists server-side.")

            samesite_enforced = False
            worst_policy = "missing"
            for c in baseline.cookie_analysis:
                ss = (c.samesite or "").lower()
                if ss == "strict":
                    samesite_enforced = True
                    worst_policy = "Strict"
                    break
                elif ss == "lax":
                    worst_policy = "Lax"
            if not samesite_enforced:
                recs.append(
                    f"Set SameSite=Strict (or at minimum Lax) on session cookies — "
                    f"current policy: {worst_policy}")

            evidence["samesite_policy"] = worst_policy

            return TokenEnforcementValidator.ServerEnforcementResult(
                endpoint_url=ep.url,
                token_field=token_field,
                token_enforced=token_enforced,
                samesite_enforced=samesite_enforced,
                origin_enforced=origin_enforced,
                evidence=evidence,
                recommendations=recs
            )

        # ── Check 1: Does server reject empty token? ──────────────────────
        if token_field and baseline.token_analysis and baseline.token_analysis.present:
            data = dict(ep.default_data or {p: "val" for p in ep.params})
            data[token_field] = ""   # submit empty token
            resp = self._client.post(ep.url, data=data,
                                     headers={"Origin": self._cfg.attacker_origin},
                                     pool="token")
            if resp and resp.status_code in (200, 201, 302):
                diff = sim_delta(baseline.body, resp.text or "")
                if diff < baseline.diff_threshold * 2:
                    token_enforced = False
                    evidence["empty_token_accepted"] = {
                        "status": resp.status_code,
                        "diff": round(diff, 4),
                        "verdict": "server accepted empty CSRF token — validation absent",
                    }
                    recs.append("Validate CSRF token server-side on every state-changing request")

        # ── Check 2: Does server reject random token? ─────────────────────
        if token_field and token_enforced:   # only if empty didn't already prove it
            data = dict(ep.default_data or {p: "val" for p in ep.params})
            data[token_field] = _random_token(32)
            resp = self._client.post(ep.url, data=data,
                                     headers={"Origin": self._cfg.attacker_origin},
                                     pool="token")
            if resp and resp.status_code in (200, 201, 302):
                diff = sim_delta(baseline.body, resp.text or "")
                if diff < baseline.diff_threshold * 2:
                    token_enforced = False
                    evidence["random_token_accepted"] = {
                        "status": resp.status_code,
                        "diff": round(diff, 4),
                        "verdict": "server accepted random CSRF token — validation absent",
                    }
                    recs.append("Reject requests with CSRF tokens not matching the session-bound value")

        # ── Check 3: Does server reject null Origin? ──────────────────────
        data = dict(ep.default_data or {p: "val" for p in ep.params})
        resp = self._client.post(ep.url, data=data,
                                  headers={"Origin": "null"}, pool="token")
        if resp and resp.status_code in (200, 201, 302):
            diff = sim_delta(baseline.body, resp.text or "")
            if diff < baseline.diff_threshold * 2:
                origin_enforced = False
                evidence["null_origin_accepted"] = {
                    "status": resp.status_code,
                    "verdict": "server accepted Origin: null (sandboxed iframe vector)",
                }
                recs.append("Reject requests with Origin: null — exploitable via sandboxed iframes")

        # ── Check 4: SameSite cookie policy ──────────────────────────────
        samesite_enforced = False
        worst_policy = "missing"
        for c in baseline.cookie_analysis:
            ss = (c.samesite or "").lower()
            if ss == "strict":
                samesite_enforced = True
                worst_policy = "Strict"
                break
            elif ss == "lax":
                worst_policy = "Lax"
        if not samesite_enforced:
            recs.append(
                f"Set SameSite=Strict (or at minimum Lax) on session cookies — "
                f"current policy: {worst_policy}")

        evidence["samesite_policy"] = worst_policy
        evidence["token_field"]     = token_field
        evidence["cookies_checked"] = [c.name for c in baseline.cookie_analysis]

        if not recs:
            recs.append("CSRF protection appears correctly implemented on this endpoint")

        return TokenEnforcementValidator.ServerEnforcementResult(
            endpoint_url      = ep.url,
            token_field       = token_field,
            token_enforced    = token_enforced,
            samesite_enforced = samesite_enforced,
            origin_enforced   = origin_enforced,
            evidence          = evidence,
            recommendations   = recs,
        )
