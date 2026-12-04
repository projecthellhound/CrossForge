"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: ThreeStepVerifier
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
from crossforge.core.http_client import AdaptiveBudgetManager, HTTPClient
from crossforge.core.models import CSRFBaseline, Endpoint, ScanConfig, VerificationGrade
from crossforge.core.utils import _random_token, sim_delta
from crossforge.modules.csrf_detection.detection_pipeline import CSRFDetectionPipeline

class ThreeStepVerifier:
    """
    Three-step deterministic CSRF proof chain.
    Step 1 — PROTECTION ABSENT: Confirm mechanism missing or bypassable
    Step 2 — FORGE ACCEPTED:    Forged cross-origin request accepted by server
    Step 3 — REPLAY CONSISTENT: Statistical significance across N replays

    Grade:
      CONFIRMED  = Steps 1 + 2 + 3 pass (statistically significant)
      PROBABLE   = Steps 1 + 2 pass, step 3 inconsistent
      CANDIDATE  = Step 1 passes, step 2 ambiguous
      REJECTED   = Step 1 fails (protection is valid)

    Mirrors LDAPi's ThreeStepVerifier adapted to CSRF context.
    """
    def __init__(self, client: HTTPClient, pipeline: CSRFDetectionPipeline,
                 cfg: ScanConfig, budget: AdaptiveBudgetManager):
        self._client   = client
        self._pipeline = pipeline
        self._cfg      = cfg
        self._budget   = budget

    def _forge_headers(self, technique: str) -> Dict[str, str]:
        """Build headers that simulate a cross-origin forged request."""
        base = {}
        if technique == "null_origin":
            base["Origin"] = "null"
        elif technique in ("spoofed_origin","json_csrf","content_type_text",
                           "fetch_no_cors","url_encoded_json"):
            base["Origin"]  = self._cfg.attacker_origin
            base["Referer"] = self._cfg.attacker_origin + "/csrf_poc"
        elif technique == "no_referer":
            pass  # no headers — Referer will be absent
        else:
            base["Origin"]  = self._cfg.attacker_origin
            base["Referer"] = self._cfg.attacker_origin + "/csrf_poc"
        # Remove X-Requested-With (simulate non-XHR cross-origin)
        return base

    def _build_payload(self, ep: Endpoint, technique: str,
                       baseline_token: Optional[str] = None,
                       wrong_token: Optional[str] = None) -> Tuple[Dict, Optional[Dict]]:
        """Build forged request data dict for a given technique."""
        data     = dict(ep.default_data or {p: "testval" for p in ep.params})
        ct_override = None

        if technique == "random_token" and baseline_token:
            data[ep.default_data.get("_csrf_field", "csrf_token")] = _random_token()
        elif technique == "empty_token" and baseline_token:
            for k in list(data.keys()):
                if any(t in k.lower() for t in ("csrf","token","xsrf")):
                    data[k] = ""
        elif technique == "wrong_session_token" and wrong_token:
            for k in list(data.keys()):
                if any(t in k.lower() for t in ("csrf","token","xsrf")):
                    data[k] = wrong_token
        elif technique == "null_token":
            for k in list(data.keys()):
                if any(t in k.lower() for t in ("csrf","token","xsrf")):
                    data[k] = "\x00"
        elif technique == "truncated_token" and baseline_token:
            for k in list(data.keys()):
                if any(t in k.lower() for t in ("csrf","token","xsrf")):
                    data[k] = baseline_token[:4]
        elif technique == "json_csrf":
            ct_override = {"Content-Type": "application/json"}
            # Remove any CSRF token fields — JSON endpoints often skip checks
            data = {k: v for k, v in data.items()
                    if not any(t in k.lower() for t in ("csrf","token","xsrf"))}
        elif technique == "content_type_text":
            ct_override = {"Content-Type": "text/plain"}
        elif technique == "url_encoded_json":
            ct_override = {"Content-Type": "application/x-www-form-urlencoded"}
            data = {k: v for k, v in data.items()
                    if not any(t in k.lower() for t in ("csrf","token","xsrf"))}
        return data, ct_override

    def _send_forged(self, ep: Endpoint, data: Dict, technique: str,
                     ct_override: Optional[Dict] = None) -> Optional[requests.Response]:
        hdrs = {**self._forge_headers(technique), **(ct_override or {})}
        if technique == "json_csrf":
            return self._client.post(ep.url, json_body=data, headers=hdrs, pool="replay")
        return self._client.request(ep.method, ep.url, data=data, headers=hdrs, pool="replay")

    def _step1_protection_absent(
        self, ep: Endpoint, technique: str, baseline: CSRFBaseline,
        baseline_token: Optional[str], wrong_token: Optional[str],
    ) -> Tuple[bool, str]:
        """Confirm CSRF protection is absent or bypassable."""
        if not self._budget.acquire_replay(): return False, "budget exhausted"
        data, ct_override = self._build_payload(ep, technique, baseline_token, wrong_token)
        resp = self._send_forged(ep, data, technique, ct_override)
        if resp is None: return False, "no response"
        diff = sim_delta(baseline.body, resp.text or "")
        if resp.status_code in (200, 201, 302) and diff < baseline.diff_threshold * 2.5:
            return True, f"forged request accepted: HTTP {resp.status_code} diff={diff:.3f}"
        if resp.status_code == 403:
            return False, f"server rejected forged request: HTTP 403"
        return False, f"HTTP {resp.status_code} diff={diff:.3f}"

    def _step2_forge_accepted(
        self, ep: Endpoint, technique: str, baseline: CSRFBaseline,
        baseline_token: Optional[str], wrong_token: Optional[str],
    ) -> Tuple[bool, str, Optional[requests.Response]]:
        """Full forged cross-origin request — server must respond with action executed."""
        if not self._budget.acquire_replay(): return False, "budget exhausted", None
        data, ct_override = self._build_payload(ep, technique, baseline_token, wrong_token)
        resp = self._send_forged(ep, data, technique, ct_override)
        if resp is None: return False, "no response", None
        result = self._pipeline.run(resp, baseline, technique)
        if result.fired and result.score >= 2.0:
            return True, f"pipeline confirmed: score={result.score:.1f} signals={[s.detector for s in result.signals]}", resp
        return False, f"pipeline: score={result.score:.1f} no confirm", resp

    def _step3_replay_consistency(
        self, ep: Endpoint, technique: str, baseline: CSRFBaseline,
        baseline_token: Optional[str], wrong_token: Optional[str],
    ) -> Tuple[int, str, bool]:
        """Statistical replay. Returns (hits, evidence_str, p_significant). Fixes trials mathematically."""
        n      = self._cfg.replay_count
        hits   = 0
        trials = 0
        for _ in range(n):
            if not (self._budget.acquire_replay() or self._budget.acquire_emergency()):
                break
            data, ct_override = self._build_payload(ep, technique, baseline_token, wrong_token)
            resp = self._send_forged(ep, data, technique, ct_override)
            if resp is None: continue
            trials += 1
            diff = sim_delta(baseline.body, resp.text or "")
            if resp.status_code in (200, 201, 302) and diff < baseline.diff_threshold * 2.5:
                hits += 1
            time.sleep(random.uniform(0.05, 0.2))
        if trials == 0:
            return 0, "no trials", False
        # Binomial significance test using actual completed trials
        p_significant = False
        if trials > 0 and hits > 0:
            cdf           = sum(comb(trials, k) * (0.5 ** trials) for k in range(hits))
            p_value       = 1.0 - cdf
            p_significant = p_value < 0.05
            ev = f"{hits}/{trials} replays [p={p_value:.3f}]{'  [SIGNIFICANT]' if p_significant else ''}"
        else:
            ev = f"0/{trials} replays"
        return hits, ev, p_significant

    def verify(
        self, ep: Endpoint, technique: str, baseline: CSRFBaseline,
        baseline_token: Optional[str] = None, wrong_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        proof: List[str] = []
        self._budget.signal_active(True)
        try:
            s1_ok, s1_ev = self._step1_protection_absent(
                ep, technique, baseline, baseline_token, wrong_token)
            proof.append(f"STEP1: {s1_ev}")
            if not s1_ok:
                return {"grade": VerificationGrade.REJECTED, "proof": proof, "confidence": 0,
                        "s1": False, "s2": False, "s3_hits": 0}

            s2_ok, s2_ev, _ = self._step2_forge_accepted(
                ep, technique, baseline, baseline_token, wrong_token)
            proof.append(f"STEP2: {s2_ev}")

            hits, s3_ev, p_significant = self._step3_replay_consistency(
                ep, technique, baseline, baseline_token, wrong_token)
            proof.append(f"STEP3: {s3_ev}")

            # Fix 5: guard against replay_count=0; Fix 10: p_significant from step3 (no recompute)
            score = (40 if s1_ok else 0) + (35 if s2_ok else 0) + (hits * 25 // max(1, self._cfg.replay_count))

            if s1_ok and s2_ok and p_significant:
                grade = VerificationGrade.CONFIRMED
            elif s1_ok and s2_ok:
                grade = VerificationGrade.PROBABLE
                if ep.is_login_ep:   # Login CSRF: step 2 alone is deterministic
                    grade = VerificationGrade.CONFIRMED
            elif s1_ok:
                grade = VerificationGrade.CANDIDATE
            else:
                grade = VerificationGrade.REJECTED

            return {"grade": grade, "proof": proof, "confidence": min(score, 100),
                    "s1": s1_ok, "s2": s2_ok, "s3_hits": hits}
        finally:
            self._budget.signal_active(False)
