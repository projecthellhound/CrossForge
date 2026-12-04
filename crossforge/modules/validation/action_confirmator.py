"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: ActionConfirmator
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
from crossforge.core.models import CSRFBaseline, Endpoint, ScanConfig
from crossforge.core.utils import sim_delta

class ActionConfirmator:
    """
    After a forged request, confirm the server actually executed the action.
    Not just "server returned 200" — verify the resource state changed.
    Mirrors LDAPi's StateValidator adapted to CSRF context.
    """
    _SUCCESS_RE = re.compile(
        r"saved|updated|changed|confirmed|success|completed|deleted|"
        r"password changed|email updated|transfer complete", re.I)
    _AUTH_RE = re.compile(
        r"logged.in|welcome|dashboard|admin|authenticated|sign.out", re.I)

    def __init__(self, client: HTTPClient, cfg: ScanConfig):
        self._client = client
        self._cfg    = cfg

    @dataclass
    class Result:
        confirmed:    bool = False
        method:       str  = ""
        evidence:     str  = ""
        narrative:    str  = ""

    def confirm(self, ep: Endpoint, forged_resp: requests.Response,
                baseline: CSRFBaseline) -> "ActionConfirmator.Result":
        r = self.Result()
        body = forged_resp.text or ""

        # Check 1: Redirect to success page
        if forged_resp.status_code in (301,302,303,307):
            loc = forged_resp.headers.get("location","")
            if any(kw in loc.lower() for kw in ("success","confirm","done","complete","dashboard")):
                r.confirmed = True; r.method = "redirect"; r.evidence = f"→ {loc!r}"
                return r

        # Check 2: Success keyword in response (not in baseline)
        if self._SUCCESS_RE.search(body) and not self._SUCCESS_RE.search(baseline.body):
            r.confirmed = True; r.method = "keyword"
            r.evidence  = self._SUCCESS_RE.search(body).group(0)
            return r

        # Check 3: Form disappeared (login form gone after bypass)
        if baseline.has_form and not re.search(r"<form[\s>]", body, re.I):
            r.confirmed = True; r.method = "form_absent"
            r.evidence  = "Login form absent after forge"
            return r

        # Check 4: Re-fetch resource to detect state change
        try:
            after = self._client.get(ep.url, pool="replay")
            if after:
                diff = sim_delta(baseline.body, after.text or "")
                if diff > baseline.diff_threshold:
                    r.confirmed = True; r.method = "state_change"
                    r.evidence  = f"Resource diff={diff:.1%} after forge"
        except Exception:
            pass
        return r
