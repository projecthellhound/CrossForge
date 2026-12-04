"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: BaselineWorkflowMapper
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
from crossforge.engines.analysis.csrf_token_analyzer import _TOKEN_FIELD_NAMES, is_csrf_field
from crossforge.core.logging_utils import ok
from crossforge.core.models import CriticalWorkflow, ScanConfig, StateSnapshot
from crossforge.engines.victim.session_manager import VictimContext
from crossforge.engines.analysis.csrf_token_analyzer import _extract_tokens

class BaselineWorkflowMapper:
    """
    Discovers state-changing endpoints and maps them to workflows with baseline credentials.
    """
    _CRITICAL_PATH_RE = re.compile(
        r"(update|change|delete|transfer|settings|admin|password|email|profile|save)",
        re.IGNORECASE
    )

    def __init__(self, victim: VictimContext, cfg: ScanConfig):
        self._victim    = victim
        self._cfg       = cfg
        self._state_eps = list(cfg.victim_state_eps or [])

    def _infer_base_data(self, html: str) -> Dict[str, Any]:
        """
        Build default form data for an endpoint, excluding anything that
        looks like an anti-CSRF token field (those are the agent's own
        subject matter -- forging them here would corrupt the baseline).

        Uses the XSRFProbe-style word-boundary matcher (is_csrf_field),
        which covers far more framework-specific field names than the
        fixed _TOKEN_FIELD_NAMES set and, for generic names (token/auth/
        hash/...), only excludes the field when its *value* also looks
        like a real token -- so a genuinely-named but non-token field
        (e.g. a "token" dropdown of game pieces) isn't silently dropped
        from the baseline. _TOKEN_FIELD_NAMES stays as a cheap first-pass
        filter for the exact names it already knows about.
        """
        data = {}
        if not html:
            return data
        # NOTE: re.finditer() always returns a truthy iterator object, even
        # with zero matches -- `if m_iter:` (the pre-migration form of this
        # check) was therefore always True, making the BeautifulSoup
        # fallback below permanently dead code. Materializing to a list
        # first so emptiness is actually detectable.
        matches = list(re.finditer(r'<input\s+[^>]*name=["\']([^"\']+)["\'][^>]*value=["\']([^"\']*)["\']', html, re.IGNORECASE))
        if matches:
            for m in matches:
                name, val = m.group(1), m.group(2) or ""
                if name.lower() not in _TOKEN_FIELD_NAMES and not is_csrf_field(name, val):
                    data[name] = val or "csrftest"
        else:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html, "html.parser")
            for inp in soup.find_all("input"):
                name = inp.get("name", "")
                val  = inp.get("value", "")
                itype= inp.get("type", "text").lower()
                if name and itype not in ("submit", "button", "image", "reset"):
                    if name.lower() not in _TOKEN_FIELD_NAMES and not is_csrf_field(name, val):
                        data[name] = val or "csrftest"
        return data

    def discover(self, endpoints: List["Endpoint"]) -> List[CriticalWorkflow]:
        """
        From a list of discovered endpoints, identify high-value POST endpoints
        and build CriticalWorkflow objects with baseline state.
        """
        workflows: List[CriticalWorkflow] = []
        seen: Set[str] = set()

        candidate_paths = [ep.url for ep in endpoints
                           if ep.method.upper() in ("POST", "PUT", "PATCH", "DELETE")
                           and self._CRITICAL_PATH_RE.search(ep.url)]

        # Deduplicate
        candidate_paths = [u for u in candidate_paths if u not in seen and not seen.add(u)]  # type: ignore

        if not candidate_paths:
            # Fallback: try commonly known state-changing paths
            candidate_paths = [
                self._cfg.target + path for path in
                ["/api/profile/update", "/api/transfer", "/api/settings",
                 "/api/password/change", "/api/email/change",
                 "/account/update", "/user/update", "/settings/save"]
            ]

        for url in candidate_paths[:15]:   # Cap to avoid budget drain
            parsed = urlparse(url)
            path   = parsed.path

            # GET the form page to capture token + infer fields
            form_url = url.rsplit("/", 1)[0] if not url.endswith("/") else url
            try:
                form_resp = self._victim.session.get(
                    url, timeout=self._cfg.timeout, allow_redirects=True,
                )
                html = form_resp.text or ""
            except Exception:
                html = ""

            ta = _extract_tokens(type("_R", (), {"text": html, "headers": {}, "cookies": {}})())

            token_location = "none"
            token_field    = ""
            valid_token    = ""

            if ta.present and ta.value:
                token_field    = ta.name or "csrf_token"
                valid_token    = ta.value
                token_location = ta.location or "form_field"

            base_data = self._infer_base_data(html)
            if valid_token:
                base_data[token_field] = valid_token

            # Capture baseline state
            before_snaps: List[StateSnapshot] = []
            for ep in self._state_eps[:5]:
                try:
                    snap = StateSnapshot.capture(self._victim, ep)
                    before_snaps.append(snap)
                except Exception:
                    pass

            workflows.append(CriticalWorkflow(
                name            = path.strip("/").replace("/", "_") or "unknown",
                path            = path,
                method          = "POST",
                base_data       = base_data,
                token_field     = token_field,
                token_location  = token_location,
                valid_token     = valid_token,
                state_endpoints = self._state_eps[:5],
                before_snapshots= before_snaps,
            ))

        ok(f"BaselineWorkflowMapper: {len(workflows)} critical workflow(s) mapped")
        return workflows
