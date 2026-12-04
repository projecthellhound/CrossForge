"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: MultiStepWorkflowAnalyzer, CrossEndpointCorrelator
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
from crossforge.core.models import CSRFBaseline, Endpoint, FindingType, HandoffFinding, ScanConfig, Severity, VerificationGrade
from crossforge.core.utils import finding_id, now_iso
from crossforge.engines.analysis.vulnerability_classifier import _remediation
from crossforge.engines.attacker.scenario_generator import build_curl_poc

class MultiStepWorkflowAnalyzer:
    """
    Detects CSRF protection gaps in multi-step workflows.
    Groups endpoints by URL pattern, checks token presence on each step,
    flags gaps where later steps lack protection.
    Mirrors LDAPi's multi-step detection logic.
    """
    def __init__(self, client: HTTPClient, cfg: ScanConfig):
        self._client = client
        self._cfg    = cfg

    def analyze(
        self, endpoints: List[Endpoint], baselines: Dict[str, CSRFBaseline]
    ) -> List[HandoffFinding]:
        findings: List[HandoffFinding] = []
        # Group by workflow_id
        groups: Dict[str, List[Endpoint]] = defaultdict(list)
        for ep in endpoints:
            if ep.workflow_id:
                groups[ep.workflow_id].append(ep)
        for wf_id, group in groups.items():
            if len(group) < 2: continue
            sorted_group = sorted(group, key=lambda e: e.workflow_step or 0)
            protected   = [ep for ep in sorted_group
                           if (bl := baselines.get(ep.key)) and bl.token_analysis and bl.token_analysis.present]
            unprotected = [ep for ep in sorted_group
                           if ep not in protected]
            # Gap: unprotected step follows a protected step
            for ep in unprotected:
                step = ep.workflow_step or 0
                min_protected_step = min((e.workflow_step or 0) for e in protected) if protected else 999
                if step > min_protected_step:
                    bl = baselines.get(ep.key)
                    findings.append(HandoffFinding(
                        finding_id    = finding_id(),
                        scan_id       = self._cfg.scan_id,
                        timestamp     = now_iso(),
                        endpoint_url  = ep.url,
                        http_method   = ep.method,
                        parameter_name= "csrf_token",
                        finding_type  = FindingType.MULTISTEP_CSRF_GAP.value,
                        technique     = "multistep_gap",
                        severity      = Severity.HIGH.value,
                        verification_grade = VerificationGrade.CONFIRMED.value,
                        reproduction_confidence = 85,
                        description   = (
                            f"Multi-step workflow '{wf_id}': step {step} "
                            f"[{ep.method} {ep.url}] lacks CSRF protection while "
                            f"earlier steps are protected. Attacker can forge step {step} directly."),
                        evidence      = {"workflow_id": wf_id, "step": step,
                                         "protected_steps": [e.url for e in protected]},
                        curl_poc      = build_curl_poc(ep, "multistep_gap",
                                                       ep.default_data or {"action":"confirm"}),
                        remediation   = _remediation(FindingType.MULTISTEP_CSRF_GAP),
                        attack_chain  = [
                            "1. Complete protected step 1 legitimately to establish state",
                            f"2. Forge step {step} ({ep.url}) directly without CSRF token",
                            "3. Final action executes without protection",
                        ],
                    ))
        return findings


class CrossEndpointCorrelator:
    """
    Detects CSRF vulnerability chains across endpoints.
    Mirrors LDAPi's CrossEndpointCorrelator adapted to CSRF context.
    Patterns:
      - Login CSRF + Admin action CSRF = Account Takeover chain
      - Same token accepted on multiple endpoints (token scope too broad)
      - Auth bypass CSRF + sensitive action CSRF = full compromise
    """
    def __init__(self): self._findings: List[HandoffFinding] = []; self._lock = threading.Lock()

    def register(self, f: HandoffFinding) -> None:
        with self._lock: self._findings.append(f)

    def correlate(self) -> List[Dict[str, Any]]:
        correlations: List[Dict] = []
        with self._lock: findings = list(self._findings)
        confirmed = [f for f in findings if f.verification_grade == VerificationGrade.CONFIRMED.value]

        # Pattern 1: Login CSRF + Admin action CSRF → full ATO chain
        login_csrf  = [f for f in confirmed if f.finding_type == FindingType.LOGIN_CSRF.value]
        admin_csrf  = [f for f in confirmed if "admin" in f.endpoint_url.lower()]
        if login_csrf and admin_csrf:
            correlations.append({
                "type":        "login_admin_ato_chain",
                "severity":    "CRITICAL",
                "description": (
                    "Login CSRF + Admin Action CSRF: attacker forces victim into "
                    "attacker session, then victim's actions execute in attacker context."),
                "endpoints":   [login_csrf[0].endpoint_url, admin_csrf[0].endpoint_url],
                "attack_chain": [
                    "1. Attacker creates account on target",
                    "2. Forges login CSRF → victim logs into attacker's account",
                    "3. Victim performs sensitive actions in attacker's session context",
                    "4. Attacker recovers victim data / benefits from victim's actions",
                ],
                "confidence_boost": 20,
            })

        # Pattern 2: Missing protection on multiple sensitive endpoints
        by_finding: Dict[str, List[HandoffFinding]] = defaultdict(list)
        for f in confirmed:
            by_finding[f.finding_type].append(f)
        miss = by_finding.get(FindingType.MISSING_CSRF_TOKEN.value, [])
        if len(miss) >= 3:
            correlations.append({
                "type":        "site_wide_csrf_missing",
                "severity":    "CRITICAL",
                "description": (
                    f"CSRF tokens missing on {len(miss)} endpoints — "
                    "site-wide implementation gap, not per-endpoint misconfiguration."),
                "endpoints":   [f.endpoint_url for f in miss],
                "confidence_boost": 15,
            })

        # Pattern 3: Weak token validation on multiple endpoints
        weak_tok = by_finding.get(FindingType.WEAK_TOKEN_VALIDATION.value, [])
        if len(weak_tok) >= 2:
            correlations.append({
                "type":        "token_validation_systemic",
                "severity":    "CRITICAL",
                "description": (
                    f"Token validation weakness on {len(weak_tok)} endpoints — "
                    "token field is cosmetic, not enforced server-side."),
                "endpoints":   [f.endpoint_url for f in weak_tok],
                "confidence_boost": 15,
            })
        return correlations
