"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: TokenValidationDepthTester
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
from crossforge.core.models import FindingType, TokenDepthResult
from crossforge.engines.analysis.csrf_token_analyzer import TokenEntropyAnalyzer, _extract_tokens
from crossforge.core.hashing import SemanticStateHasher

class TokenValidationDepthTester:
    """
    v3.0: Six surgical token validation sub-tests.

    Tests ranked by weight (session_binding most critical at 0.30):
      1. session_binding      (0.30) — Can stolen token work in a different session?
      2. enforcement          (0.25) — Can we omit the token entirely?
      3. mutation_tolerance   (0.20) — Can we modify the token and still succeed?
      4. cross_user_reuse     (0.15) — Does token A work when submitted by user B?
      5. expiration           (0.07) — Does the token expire?
      6. entropy              (0.03) — Is the token truly random?

    An endpoint MUST pass tests 1 and 2 (weight 0.55 combined) to be considered
    adequately protected. Failing either is an immediate BROKEN verdict.
    """

    _WEIGHTS = {
        "session_binding":    0.30,
        "enforcement":        0.25,
        "mutation_tolerance": 0.20,
        "cross_user_reuse":   0.15,
        "expiration":         0.07,
        "entropy":            0.03,
    }
    _MANDATORY = {"session_binding", "enforcement"}

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def run(self, ep: "Endpoint", baseline: "CSRFBaseline") -> TokenDepthResult:
        """Run all six tests and return a comprehensive depth result."""
        token_field = (baseline.token_analysis.field_name
                       if baseline.token_analysis else "csrf_token")
        token_val   = (baseline.token_analysis.value
                       if baseline.token_analysis and baseline.token_analysis.present
                       else None)

        tests: Dict[str, Dict] = {}
        tests["session_binding"]    = self._test_session_binding(ep, token_field, token_val)
        tests["enforcement"]        = self._test_enforcement(ep, token_field, baseline)
        tests["mutation_tolerance"] = self._test_mutation(ep, token_field, token_val, baseline)
        tests["cross_user_reuse"]   = self._test_cross_user_reuse(ep, token_field, token_val)
        tests["expiration"]         = self._test_expiration(ep, token_field, token_val)
        tests["entropy"]            = self._test_entropy(token_val)

        # Weighted strength score
        score = sum(
            self._WEIGHTS[name] for name, result in tests.items()
            if result.get("passed") is True
        )

        critical_failures = [
            name for name in self._MANDATORY
            if tests.get(name, {}).get("passed") is False
        ]
        vulnerabilities = [
            name for name, result in tests.items()
            if result.get("passed") is False
        ]

        if critical_failures:
            verdict = "BROKEN"
        elif score >= 0.85:
            verdict = "STRONG"
        elif score >= 0.60:
            verdict = "MODERATE"
        else:
            verdict = "WEAK"

        return TokenDepthResult(
            endpoint_url=ep.url,
            strength_score=round(score, 3),
            tests=tests,
            critical_failures=critical_failures,
            vulnerabilities=vulnerabilities,
            overall_verdict=verdict,
        )

    # ── Sub-test 1: Session Binding ────────────────────────────────────────

    def _test_session_binding(self, ep: "Endpoint", token_field: str,
                              token_val: Optional[str]) -> Dict:
        """Can a token from session A succeed in a completely fresh session B?"""
        if not token_val:
            return {"passed": None, "reason": "no_token_to_test", "severity": "INFO"}
        try:
            fresh = requests.Session()
            fresh.verify = self._cfg.verify_ssl
            if self._cfg.proxy:
                fresh.proxies = {"http": self._cfg.proxy, "https": self._cfg.proxy}

            payload = {p: "test_binding" for p in (ep.params or ["data"])[:4]}
            payload[token_field] = token_val

            r = fresh.post(ep.url, data=payload,
                           timeout=self._cfg.timeout, allow_redirects=False)
            # If fresh session with stolen token succeeds → token not session-bound
            not_bound = r.status_code not in (400, 401, 403, 422)
            return {
                "passed": not not_bound,
                "status_code": r.status_code,
                "severity": "CRITICAL" if not_bound else "PASS",
                "evidence": "Fresh session accepted stolen token" if not_bound else "Correctly rejected",
                "finding_type": FindingType.TOKEN_NOT_SESSION_BOUND.value if not_bound else None,
            }
        except Exception as exc:
            return {"passed": None, "reason": str(exc)[:80], "severity": "INFO"}

    # ── Sub-test 2: Enforcement ────────────────────────────────────────────

    def _test_enforcement(self, ep: "Endpoint", token_field: str,
                          baseline: "CSRFBaseline") -> Dict:
        """Can we omit the token field entirely and still succeed?"""
        if not self._client._budget.acquire_token():
            return {"passed": None, "reason": "budget_exhausted", "severity": "INFO"}
        try:
            payload = {p: "test_enforce" for p in (ep.params or ["data"])[:4]}
            # Intentionally do NOT include token_field
            if token_field in payload:
                del payload[token_field]

            r = self._client.post(ep.url, data=payload,
                                  headers={"Origin": self._cfg.attacker_origin},
                                  pool="token")
            if r is None:
                return {"passed": None, "reason": "no_response", "severity": "INFO"}

            # Success response = token not required = BROKEN enforcement
            token_optional = r.status_code in (200, 201, 302, 204)
            sem = SemanticStateHasher.response_semantic_meaning(r, baseline.body)

            # Refine: if success keyword present in response → definitely broken
            definitely_broken = token_optional and sem.get("success", False)

            return {
                "passed": not token_optional,
                "status_code": r.status_code,
                "severity": "CRITICAL" if definitely_broken else ("HIGH" if token_optional else "PASS"),
                "evidence": (f"Endpoint accepted request without token (HTTP {r.status_code})"
                             if token_optional else "Correctly rejected missing token"),
                "semantic_success": sem.get("success"),
                "finding_type": FindingType.TOKEN_OMISSION_BYPASS.value if token_optional else None,
            }
        except Exception as exc:
            return {"passed": None, "reason": str(exc)[:80], "severity": "INFO"}

    # ── Sub-test 3: Mutation Tolerance ────────────────────────────────────

    def _test_mutation(self, ep: "Endpoint", token_field: str,
                       token_val: Optional[str],
                       baseline: "CSRFBaseline") -> Dict:
        """Can we mutate the token and still bypass validation?"""
        if not token_val or not isinstance(token_val, str) or len(token_val) < 4 or not self._client._budget.acquire_token():
            return {"passed": None, "reason": "no_token_or_budget_or_short", "severity": "INFO"}

        mutations = {
            "append_x":    token_val + "X",
            "remove_last": token_val[:-1] if len(token_val) > 4 else token_val + "Y",
            "uppercase":   token_val.upper(),
            "lowercase":   token_val.lower(),
        }

        successful_mutations = []
        try:
            for mut_name, mutated in mutations.items():
                payload = {p: "test_mutation" for p in (ep.params or ["data"])[:4]}
                payload[token_field] = mutated
                r = self._client.post(ep.url, data=payload,
                                      headers={"Origin": self._cfg.attacker_origin},
                                      pool="token")
                if r and r.status_code not in (400, 401, 403, 422):
                    successful_mutations.append({"mutation": mut_name, "status": r.status_code})

            passed = len(successful_mutations) == 0
            return {
                "passed": passed,
                "severity": "HIGH" if not passed else "PASS",
                "successful_mutations": successful_mutations,
                "evidence": (f"Mutations accepted: {[m['mutation'] for m in successful_mutations]}"
                             if not passed else "All mutations rejected"),
                "finding_type": FindingType.TOKEN_MUTATION_BYPASS.value if not passed else None,
            }
        except Exception as exc:
            return {"passed": None, "reason": str(exc)[:80], "severity": "INFO"}

    # ── Sub-test 4: Cross-User Reuse ──────────────────────────────────────

    def _test_cross_user_reuse(self, ep: "Endpoint", token_field: str,
                               token_val: Optional[str]) -> Dict:
        """Can user A's token be submitted by a completely different (anon) user?"""
        if not token_val:
            return {"passed": None, "reason": "no_token_to_test", "severity": "INFO"}
        try:
            # Use fresh session with NO victim cookies — simulates different user
            anon = requests.Session()
            anon.verify = self._cfg.verify_ssl

            payload = {p: "test_reuse" for p in (ep.params or ["data"])[:4]}
            payload[token_field] = token_val

            r = anon.post(ep.url, data=payload,
                          headers={"Origin": self._cfg.attacker_origin},
                          timeout=self._cfg.timeout, allow_redirects=False)

            reusable = r.status_code not in (400, 401, 403, 422)
            return {
                "passed": not reusable,
                "status_code": r.status_code,
                "severity": "HIGH" if reusable else "PASS",
                "evidence": ("Token accepted by anonymous session — not user-bound"
                             if reusable else "Anonymous session correctly rejected"),
                "finding_type": FindingType.TOKEN_CROSS_USER_REUSE.value if reusable else None,
            }
        except Exception as exc:
            return {"passed": None, "reason": str(exc)[:80], "severity": "INFO"}

    # ── Sub-test 5: Expiration ────────────────────────────────────────────

    def _test_expiration(self, ep: "Endpoint", token_field: str,
                         token_val: Optional[str]) -> Dict:
        """Do tokens change between requests? Static tokens are weaker."""
        if not token_val or not self._client._budget.acquire_token():
            return {"passed": None, "reason": "no_token_or_budget", "severity": "INFO"}
        try:
            r = self._client.get(ep.url, pool="token")
            if r is None:
                return {"passed": None, "reason": "no_response", "severity": "INFO"}
            ti = _extract_tokens(r)
            new_token = ti.value if ti.present else None

            rotated = (new_token is not None and new_token != token_val)
            return {
                "passed": rotated,
                "severity": "LOW" if not rotated else "PASS",
                "evidence": ("Token rotated per-request (strong)" if rotated
                             else "Token appears static — no per-request rotation"),
            }
        except Exception as exc:
            return {"passed": None, "reason": str(exc)[:80], "severity": "INFO"}

    # ── Sub-test 6: Entropy ───────────────────────────────────────────────

    def _test_entropy(self, token_val: Optional[str]) -> Dict:
        """Is the token cryptographically random?"""
        if not token_val:
            return {"passed": None, "reason": "no_token", "severity": "INFO"}
        analysis = TokenEntropyAnalyzer.analyze(token_val)
        strong = analysis["quality"] in ("STRONG", "MODERATE")
        return {
            "passed": strong,
            "entropy": analysis["entropy"],
            "quality": analysis["quality"],
            "length":  analysis["length"],
            "issues":  analysis["issues"],
            "severity": "MEDIUM" if not strong else "PASS",
            "evidence": f"Token quality: {analysis['quality']} (entropy={analysis['entropy']:.2f})",
        }
