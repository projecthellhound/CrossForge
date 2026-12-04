"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: ControlPlaneIntelligence, AdaptiveScanController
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
from crossforge.core.logging_utils import warn
from crossforge.core.models import ProtectionModel, ScanConfig
from crossforge.engines.analysis.confidence_engine import CSRFLearningMemory

class ControlPlaneIntelligence:
    """
    Adaptive scan brain — governs all phases.
    Sense → Think → Act → Persist loop.
    Mirrors LDAPi's ControlPlaneIntelligence adapted to CSRF context.
    """
    def __init__(self, cfg: ScanConfig, client: HTTPClient):
        self._cfg    = cfg
        self._client = client
        self.framework          = "generic"
        self.protection_model   = ProtectionModel.UNKNOWN.value
        self.token_rotation     = False
        self.adaptive_delay     = 0.0
        self._rate_limits       = 0
        self._consec_blocks     = 0
        self._tech_outcomes:    Dict[str, List[int]] = defaultdict(lambda: [0, 0])
        self._lock              = threading.Lock()

    def on_framework(self, fw: str) -> None:
        self.framework = fw

    def on_protection_model(self, model: str) -> None:
        self.protection_model = model

    def on_token_rotation(self, rotating: bool) -> None:
        self.token_rotation = rotating

    def on_rate_limit(self, url: str) -> float:
        with self._lock:
            self._rate_limits   += 1
            self._consec_blocks += 1
            self.adaptive_delay  = min(0.5 * (2 ** min(self._consec_blocks, 5)), 15.0)
        warn(f"[CP] Rate limit on {url[:50]} — delay={self.adaptive_delay:.1f}s")
        time.sleep(self.adaptive_delay)
        return self.adaptive_delay

    def on_success(self, url: str) -> None:
        with self._lock:
            self._consec_blocks = max(0, self._consec_blocks - 1)
            self.adaptive_delay = max(0.0, self.adaptive_delay * 0.8)

    def record_technique(self, technique: str, success: bool) -> None:
        with self._lock:
            o = self._tech_outcomes[technique]
            if success: o[0] += 1
            else:       o[1] += 1

    def adapt_replay_strategy(self) -> str:
        if not self.protection_model or self.protection_model == ProtectionModel.NO_PROTECTION.value:
            return "NO_TOKEN"
        if self.token_rotation:      return "FRESH_TOKEN"
        if self.protection_model == ProtectionModel.CUSTOM_HEADER.value: return "HEADER_ONLY"
        return "REUSE_TOKEN"

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            top = sorted(self._tech_outcomes.items(),
                         key=lambda x: x[1][0], reverse=True)[:5]
            return {
                "framework":       self.framework,
                "protection_model":self.protection_model,
                "token_rotation":  self.token_rotation,
                "adaptive_delay":  self.adaptive_delay,
                "rate_limit_hits": self._rate_limits,
                "top_techniques":  [(t, o[0], o[1]) for t, o in top],
            }


class AdaptiveScanController:
    """
    Dynamically re-prioritises the endpoint scan queue based on real-time findings.

    Rules:
    - If a technique fires on endpoint A, promote that technique on related endpoints.
    - If an endpoint yields a CONFIRMED finding, promote all endpoints in the same
      workflow group to HIGH priority.
    - If an endpoint yields only FP hits, deprioritise it.
    - If budget < 20%, skip all but CRITICAL/HIGH-risk endpoints.

    This ensures the scanner behaves like a skilled attacker: pivot on confirmed
    wins, don't waste budget on dead ends.
    """

    def __init__(self, budget: AdaptiveBudgetManager,
                 memory: CSRFLearningMemory):
        self._budget  = budget
        self._memory  = memory
        self._lock    = threading.Lock()
        self._confirmed_workflows: Set[str] = set()
        self._fp_endpoints:        Set[str] = set()
        self._hot_techniques:      List[str] = []

    def on_confirmed(self, finding: "HandoffFinding") -> None:
        """React to a confirmed finding: escalate related endpoints."""
        with self._lock:
            self._memory.mark_success(finding.endpoint_url, finding.technique)
            self._hot_techniques.append(finding.technique)
            wf = finding.workflow_context.get("workflow_id")
            if wf:
                self._confirmed_workflows.add(wf)
        self._budget.signal_active(True)

    def on_fp(self, ep: "Endpoint") -> None:
        with self._lock:
            self._fp_endpoints.add(ep.key)

    def should_skip(self, ep: "Endpoint") -> bool:
        """Return True if this endpoint should be skipped given current scan state."""
        with self._lock:
            # Only skip if repeated FP AND very low risk AND not auth-related
            if (ep.key in self._fp_endpoints and ep.csrf_risk < 20
                    and not ep.is_auth_ep and not ep.is_login_ep):
                return True
        remaining_pct = 1.0 - (
            self._budget.total_used() / max(1, self._budget.total))
        # Budget crisis: skip only the absolute lowest-value endpoints
        if remaining_pct < 0.15 and ep.csrf_risk < 10 and not ep.is_auth_ep:
            return True
        return False

    def prioritise(self, eps: List["Endpoint"]) -> List["Endpoint"]:
        """Re-rank endpoint list based on current findings intelligence."""
        with self._lock:
            hot = set(self._hot_techniques)
            conf_wf = set(self._confirmed_workflows)
            fp_eps  = set(self._fp_endpoints)

        def _score(ep: "Endpoint") -> float:
            s = float(ep.csrf_risk)
            if ep.is_login_ep:                s += 30
            if ep.is_auth_ep:                 s += 20
            if ep.workflow_id in conf_wf:     s += 25   # related workflow confirmed
            if ep.key in fp_eps:              s -= 20   # depress FP endpoints
            return s

        return sorted(eps, key=_score, reverse=True)
