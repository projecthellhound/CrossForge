"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: ForensicVerdictEngine, ForensicStateVerifier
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
from crossforge.core.models import ExploitEvidence, FindingType, ForensicVerdict, StateSnapshot, TokenDepthResult
from crossforge.core.hashing import SemanticStateHasher

class ForensicVerdictEngine:
    """
    v3.0: Synthesises all validation results into a forensic verdict.

    Starts with vulnerability_score = 1.0 (assume vulnerable).
    Each passed test REDUCES the score. Only endpoints that pass all critical
    tests achieve SAFE verdict. This inverts the burden of proof.

    Gate 1 (Token Validation): 40% of vulnerability score
    Gate 2 (Cross-Origin State): 35% of vulnerability score
    Gate 3 (Idempotency):        25% of vulnerability score
    """

    def synthesise(
        self,
        ep: "Endpoint",
        baseline: "CSRFBaseline",
        token_depth: Optional[TokenDepthResult],
        cross_origin: Optional["ThreeSessionOrchestrator.CrossOriginResult"],
        idempotent: bool = False,
    ) -> ForensicVerdict:

        vuln_score = 1.0  # Start at fully vulnerable
        factors    = []
        primary_ft = None

        # ── Gate 1: Token Validation ────────────────────────────────────────
        token_strength = 0.0
        if token_depth:
            token_strength = token_depth.strength_score
            reduction = token_strength * 0.40
            vuln_score -= reduction
            if token_depth.overall_verdict == "BROKEN":
                factors.append(f"Token validation BROKEN (score={token_strength:.2f})")
                primary_ft = (token_depth.critical_failures[0]
                              if token_depth.critical_failures else FindingType.WEAK_TOKEN_VALIDATION.value)
            elif token_depth.overall_verdict == "STRONG":
                factors.append(f"Token validation STRONG (score={token_strength:.2f})")
            else:
                factors.append(f"Token validation {token_depth.overall_verdict} (score={token_strength:.2f})")
        else:
            # No token detected = worst case
            factors.append("No CSRF token detected on state-changing endpoint")
            primary_ft = FindingType.MISSING_CSRF_TOKEN.value

        # ── Gate 2: Cross-Origin State Modification ──────────────────────────
        cors_confidence = 0.0
        evidence_tier   = "T3_WEAK"
        if cross_origin:
            cors_confidence = cross_origin.confidence
            evidence_tier   = cross_origin.evidence_tier
            if cross_origin.state_changed and cross_origin.request_was_processed:
                # Attacker confirmed modified state — strongest evidence
                vuln_score -= 0.0  # No reduction — this CONFIRMS vulnerability
                factors.append(f"Cross-origin state modification CONFIRMED by observer "
                               f"({evidence_tier}, confidence={cors_confidence:.0%})")
                primary_ft = primary_ft or FindingType.CROSS_ORIGIN_STATE_CHANGE.value
            elif cross_origin.is_cached_fp:
                # Result unreliable due to caching
                vuln_score -= 0.10  # Minimal reduction
                factors.append(f"Cross-origin test UNRELIABLE (cached response detected)")
            else:
                # Attacker was blocked — reduce vulnerability score
                reduction = (1.0 - cors_confidence) * 0.35
                vuln_score -= reduction
                factors.append(f"Cross-origin request {'processed' if cross_origin.request_was_processed else 'blocked'} "
                               f"(status={cross_origin.attacker_status})")
        else:
            factors.append("Cross-origin test not executed (no victim session)")

        # ── Gate 3: Idempotency ──────────────────────────────────────────────
        if idempotent:
            vuln_score -= 0.25
            factors.append("Endpoint is idempotent (identical requests = identical responses)")
        else:
            factors.append("Endpoint is NOT idempotent (modifies state)")

        # ── Clamp and determine verdict ──────────────────────────────────────
        vuln_score = max(0.0, min(1.0, vuln_score))
        confidence = vuln_score

        if vuln_score >= 0.60:
            verdict = "VULNERABLE"
        elif vuln_score >= 0.35:
            verdict = "PROBABLE"
        elif vuln_score >= 0.15:
            verdict = "LOW_RISK"
        else:
            verdict = "SAFE"

        # Override: confirmed cross-origin state change = always VULNERABLE
        if (cross_origin and cross_origin.state_changed and
                cross_origin.request_was_processed and not cross_origin.is_cached_fp):
            verdict = "VULNERABLE"
            confidence = 0.95

        return ForensicVerdict(
            endpoint_url=ep.url,
            verdict=verdict,
            confidence=round(confidence, 3),
            vulnerability_score=round(vuln_score, 3),
            token_strength=token_strength,
            cross_origin_confidence=cors_confidence,
            evidence_tier=evidence_tier,
            factors=factors,
            primary_finding_type=primary_ft,
        )


class ForensicStateVerifier:
    """
    Five-method state change verification engine.
    Eliminates false positives by requiring empirical proof of state mutation.

    Method 1: Response semantic analysis (status + success keywords)
    Method 2: API state query (before/after hash comparison)
    Method 3: SemanticStateHasher delta (JSON field-level diff)
    Method 4: Transaction ID extraction (confirmation numbers, IDs in response)
    Method 5: Semantic response meaning (SemanticStateHasher.response_semantic_meaning)
    """

    def __init__(self, victim: "VictimContext", state_endpoints: List[str]):
        self._victim = victim
        self._state_eps = list(state_endpoints or [])

    def verify(self,
               response: requests.Response,
               before_snapshots: List[StateSnapshot],
               attack_vector: str,
               endpoint: str,
               curl_poc: str) -> ExploitEvidence:
        """Run all 5 methods and return consolidated evidence."""

        # Method 1: Response analysis
        body = response.text or ""
        body_l = body.lower()
        resp_success = (
            response.status_code < 400
            and not any(kw in body_l for kw in
                        ["invalid", "forbidden", "rejected", "error", "denied", "csrf", "mismatch"])
            and any(kw in body_l for kw in
                    ["success", "updated", "saved", "ok", "created", "accepted", "confirmed"])
        )

        # Method 4: Transaction ID extraction (runs fast, no network)
        tx_ids = {}
        for pat, name in [
            (r'(?:transaction|tx)[_\-]?id["\s:=]+([a-zA-Z0-9\-]{4,})', "transaction_id"),
            (r'confirmation[_\-]?(?:num|code|id)["\s:=]+([a-zA-Z0-9\-]{4,})', "confirmation"),
            (r'order[_\-]?id["\s:=]+([a-zA-Z0-9\-]{4,})', "order_id"),
            (r'receipt[_\-]?(?:id|number)["\s:=]+([a-zA-Z0-9\-]{4,})', "receipt"),
            (r'balance["\s:=]+[\$€£]?([\d,\.]+)', "balance"),
        ]:
            m = re.search(pat, body, re.I)
            if m:
                tx_ids[name] = m.group(1)

        # Method 5: Semantic response meaning
        sem = SemanticStateHasher.response_semantic_meaning(response)

        # Method 2 + 3: API state query + hash comparison
        after_snapshots: List[StateSnapshot] = []
        hash_changed = False
        after_data: Dict[str, Any] = {}

        for ep in self._state_eps:
            snap_after = StateSnapshot.capture(self._victim, ep)
            after_snapshots.append(snap_after)
            snap_before = next((s for s in before_snapshots if s.endpoint == ep), None)
            if snap_before:
                if snap_after.semantic_hash != snap_before.semantic_hash:
                    hash_changed = True
                    after_data = snap_after.data

        # Method 3: JSON field-level semantic delta
        semantic_delta: Dict[str, Any] = {}
        for snap_after in after_snapshots:
            snap_before = next((s for s in before_snapshots if s.endpoint == snap_after.endpoint), None)
            if snap_before:
                b_data = snap_before.data.get("data", {})
                a_data = snap_after.data.get("data", {})
                if isinstance(b_data, dict) and isinstance(a_data, dict):
                    for k in set(list(b_data.keys()) + list(a_data.keys())):
                        if b_data.get(k) != a_data.get(k):
                            semantic_delta[k] = {
                                "before": b_data.get(k),
                                "after":  a_data.get(k),
                            }

        # Consolidate: confirmed if ≥ 2 methods agree
        signals = sum([
            1 if resp_success else 0,
            1 if hash_changed else 0,
            1 if bool(tx_ids) else 0,
            1 if sem.get("success") else 0,
            1 if bool(semantic_delta) else 0,
        ])
        confirmed = signals >= 2
        confidence = min(99, 40 + signals * 12 + (10 if hash_changed else 0)
                         + (5 if bool(tx_ids) else 0))

        evidence_method = (
            "semantic_diff"   if semantic_delta else
            "api_query"       if hash_changed else
            "transaction_ids" if tx_ids else
            "response"        if resp_success else
            "none"
        )

        b_snap = before_snapshots[0] if before_snapshots else None

        return ExploitEvidence(
            endpoint        = endpoint,
            attack_vector   = attack_vector,
            state_before    = b_snap.data if b_snap else {},
            state_after     = after_data or {"raw": body[:500]},
            hash_before     = b_snap.semantic_hash if b_snap else "",
            hash_after      = after_snapshots[0].semantic_hash if after_snapshots else "",
            hash_changed    = hash_changed,
            response_status = response.status_code,
            response_success= resp_success,
            semantic_delta  = semantic_delta,
            transaction_ids = tx_ids,
            curl_poc        = curl_poc,
            confirmed       = confirmed,
            confidence      = confidence,
            evidence_method = evidence_method,
        )
