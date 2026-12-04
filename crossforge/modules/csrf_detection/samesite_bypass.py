"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: SameSiteBypassAnalyzer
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
from crossforge.core.models import FindingType
from crossforge.core.utils import classify_path_heuristics

class SameSiteBypassAnalyzer:
    """
    v3.0: Active SameSite=Lax bypass detection.

    SameSite=Lax allows cookies to be sent on TOP-LEVEL NAVIGATION (user clicking
    a link that navigates to target.com). If a state-modifying endpoint also accepts
    GET requests, an attacker can bypass SameSite=Lax via a link click.

    Two-part test:
      1. Does session cookie use SameSite=Lax (or is missing)?
      2. Does endpoint accept GET for state modification?
      Both True → top-level navigation CSRF is possible.
    """

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def test(self, ep: "Endpoint", baseline: "CSRFBaseline") -> Optional[Dict]:
        """Returns finding if SameSite=Lax + GET-state-change bypass exists."""
        if not self._cfg.samesite_lax_test:
            return None

        # Check SameSite policy on all session cookies
        lax_cookies = []
        missing_cookies = []
        for c in baseline.cookie_analysis:
            ss = (c.samesite or "").lower()
            if ss == "lax":
                lax_cookies.append(c.name)
            elif ss in ("", "missing", "none"):
                missing_cookies.append(c.name)

        # Only test if SameSite is Lax or missing (Strict is safe)
        vulnerable_cookies = lax_cookies + missing_cookies
        if not vulnerable_cookies:
            return None

        # Check: does endpoint accept GET for state modification?
        if ep.method.upper() == "GET":
            # Already a GET endpoint — check if it modifies state
            if classify_path_heuristics(ep.url, ep.method)["is_state_change"]:
                return self._build_finding(ep, vulnerable_cookies, lax_cookies,
                                           "endpoint_is_get_state_change")
        else:
            # POST endpoint — does it also accept GET? (method override)
            if not self._client._budget.acquire_token():
                return None
            try:
                r = self._client.get(
                    ep.url,
                    params={p: "samesite_test" for p in (ep.params or ["a"])[:2]},
                    pool="token")
                if r and r.status_code not in (405, 400, 404):
                    # Endpoint accepted GET — could be exploited via top-level nav
                    return self._build_finding(ep, vulnerable_cookies, lax_cookies,
                                               "get_method_accepted_on_post_endpoint")
            except Exception:
                pass
        return None

    def _build_finding(self, ep: "Endpoint", vulnerable_cookies: List[str],
                       lax_cookies: List[str], vector: str) -> Dict:
        policy = "SameSite=Lax" if lax_cookies else "SameSite=missing"
        return {
            "finding_type": FindingType.SAMESITE_LAX_BYPASS.value,
            "severity":     "MEDIUM",
            "vector":       vector,
            "cookies":      vulnerable_cookies,
            "samesite_policy": policy,
            "description": (
                f"SameSite bypass via top-level navigation: "
                f"Cookie policy is {policy} and endpoint accepts GET. "
                f"Attacker can trick victim into clicking a link that navigates to "
                f"{ep.url} with forged parameters—browser sends cookies automatically."
            ),
            "attack_chain": [
                "1. Attacker crafts URL: " + ep.url + "?action=harmful_value",
                "2. Victim clicks link (top-level navigation)",
                f"3. Browser sends {policy} cookies automatically",
                "4. Server processes request as authenticated action",
            ],
        }
