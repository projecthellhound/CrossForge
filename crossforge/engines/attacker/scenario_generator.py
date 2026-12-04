"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: build_curl_poc, CSRFTechniqueEngine, _build_for_endpoint_v2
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
from crossforge.core.models import Endpoint, Technique, TechniqueTier

def build_curl_poc(ep: Endpoint, technique: str, payload_data: Dict[str,str],
                   extra_headers: Optional[Dict[str,str]] = None) -> str:
    hdr = ""
    if extra_headers:
        for k, v in extra_headers.items():
            hdr += f" -H '{k}: {v}'"
    if ep.method.upper() == "POST":
        if ep.use_json:
            body = json.dumps(payload_data)
            return f"curl -sk -X POST '{ep.url}'{hdr} -H 'Content-Type: application/json' -d '{body}'"
        data_str = "&".join(f"{quote(k)}={quote(v)}" for k, v in payload_data.items())
        return f"curl -sk -X POST '{ep.url}'{hdr} -d '{data_str}'"
    qs = "&".join(f"{quote(k)}={quote(v)}" for k, v in payload_data.items())
    return f"curl -sk '{ep.url}?{qs}'{hdr}"


class CSRFTechniqueEngine:
    """
    Tiered CSRF bypass technique library.
    T0 — Quick qualify probe (1 request)
    T1 — Core protection analysis (token, SameSite, Origin)
    T2 — Token validation testing (THE CRITICAL missing check)
    T3 — Advanced bypass techniques (JSON, content-type, null origin)
    T4 — Workflow & structural analysis (multi-step, GET abuse)
    """

    # ── T0: Qualify ────────────────────────────────────────────────────────
    T0 = [
        Technique("baseline_probe", TechniqueTier.T0_QUALIFY, "Verify endpoint accepts baseline request", 10),
    ]

    # ── T1: Core checks (passive analysis) ────────────────────────────────
    T1 = [
        Technique("token_presence",     TechniqueTier.T1_CORE, "Check CSRF token presence in form/headers", 10),
        Technique("samesite_analysis",  TechniqueTier.T1_CORE, "Analyse SameSite cookie policy", 9),
        Technique("origin_passive",     TechniqueTier.T1_CORE, "Passive Origin/Referer check", 8),
        Technique("cookie_attributes",  TechniqueTier.T1_CORE, "Check Secure/HttpOnly cookie flags", 7),
        Technique("login_csrf_check",   TechniqueTier.T1_CORE, "Check if login endpoint has CSRF protection", 9),
    ]

    # ── T2: Token validation (CRITICAL gap — current tools miss this) ──────
    T2 = [
        Technique("random_token",        TechniqueTier.T2_VALIDATE, "Send request with random token value",         10, True),
        Technique("empty_token",         TechniqueTier.T2_VALIDATE, "Send request with empty token value",          9,  True),
        Technique("wrong_session_token", TechniqueTier.T2_VALIDATE, "Send request with token from another session", 9,  True),
        Technique("reused_token",        TechniqueTier.T2_VALIDATE, "Replay previously used token value",           8,  True),
        Technique("truncated_token",     TechniqueTier.T2_VALIDATE, "Send request with truncated token",            7,  True),
        Technique("null_token",          TechniqueTier.T2_VALIDATE, "Send request with null-byte token",            6,  True),
    ]

    # ── T3: Advanced bypasses ──────────────────────────────────────────────
    T3 = [
        Technique("json_csrf",           TechniqueTier.T3_BYPASS, "POST JSON without X-Requested-With header",    10),
        Technique("content_type_text",   TechniqueTier.T3_BYPASS, "POST with Content-Type: text/plain + JSON body",9),
        Technique("null_origin",         TechniqueTier.T3_BYPASS, "Send Origin: null (sandboxed iframe vector)",   9),
        Technique("spoofed_origin",      TechniqueTier.T3_BYPASS, "Send cross-origin Origin header",               8),
        Technique("no_referer",          TechniqueTier.T3_BYPASS, "Strip Referer header entirely",                  8),
        Technique("method_override",     TechniqueTier.T3_BYPASS, "POST with X-HTTP-Method-Override: DELETE",       7),
        Technique("fetch_no_cors",       TechniqueTier.T3_BYPASS, "Simulate fetch with no-cors mode (no custom hdrs)",7),
        Technique("url_encoded_json",    TechniqueTier.T3_BYPASS, "Send JSON body URL-encoded",                    6),
    ]

    # ── T4: Workflow & structural ──────────────────────────────────────────
    T4 = [
        Technique("get_state_change",    TechniqueTier.T4_WORKFLOW, "GET endpoint that performs state change",     9),
        Technique("multistep_gap",       TechniqueTier.T4_WORKFLOW, "Workflow step lacking CSRF token",            9),
        Technique("token_scope_broad",   TechniqueTier.T4_WORKFLOW, "CSRF token accepted on unrelated endpoint",   8),
        Technique("login_csrf",          TechniqueTier.T4_WORKFLOW, "Login endpoint has no CSRF protection",       8),
    ]

    # T5 — SameSite=Lax bypass tier (promoted from a runtime monkey-patch in
    # the original monolith into a first-class class attribute).
    T5 = [
        Technique("samesite_lax_nav",     TechniqueTier.T3_BYPASS,
                  "SameSite=Lax top-level navigation bypass (GET)", 10, True),
        Technique("samesite_form_get",    TechniqueTier.T3_BYPASS,
                  "SameSite=Lax: form method=GET to trigger state change", 9, True),
        Technique("samesite_lax_img_tag", TechniqueTier.T3_BYPASS,
                  "SameSite=Lax: <img src> GET side-channel", 7, True),
        Technique("wrong_session_token",  TechniqueTier.T2_VALIDATE,
                  "Token from a different authenticated session (cross-session reuse)", 9, True),
        Technique("token_scope_global",   TechniqueTier.T2_VALIDATE,
                  "Token from endpoint A accepted on endpoint B (global scope)", 8, True),
    ]

    @classmethod
    def build_for_endpoint(
        cls, ep: Endpoint, profile: "CSRFTargetProfiler.Profile",
        memory: "CSRFLearningMemory", options,
    ) -> List[Technique]:
        """
        Build ordered technique list for one endpoint.
        Respects profile strategy: LENIENT → aggressive T2/T3 first.
        Adds the T5 SameSite bypass tier when the profiled cookie policy is
        SameSite=Lax and the caller opted in via `options.samesite_lax_test`.
        Framework-specific bypass hints (from FrameworkProfile) take priority
        over the generic profile.bypass_order when ordering T3.
        EMA-sorts within tiers using learning memory.
        """
        techs: List[Technique] = []
        # Always run T1
        techs.extend(cls.T1)
        # T2 always: test validation if token is present; test no-token bypass if absent
        techs.extend(cls.T2)

        # T5: SameSite=Lax bypass (if SameSite=Lax detected AND caller allows it)
        if getattr(options, "samesite_lax_test", False) and profile.samesite_lax:
            techs.extend(cls.T5)

        # T3 in bypass order — prefer framework-specific hints, fall back to
        # the generic protection-model bypass order
        t3_map = {t.name: t for t in cls.T3}
        fw_hints = getattr(profile, "fw_bypass_hints", [])
        ordered_names = fw_hints if fw_hints else profile.bypass_order
        for name in ordered_names:
            if name in t3_map:
                techs.append(t3_map[name])
        # Any T3 not in bypass order (append at end)
        in_order = set(ordered_names)
        for t in cls.T3:
            if t.name not in in_order:
                techs.append(t)
        # T4 always
        techs.extend(cls.T4)
        # EMA-sort within each tier
        def _ema_score(tech: Technique) -> float:
            return memory.ema_score(ep.url, tech.name)
        techs.sort(key=lambda t: (t.tier.value, -_ema_score(t)))
        return techs
