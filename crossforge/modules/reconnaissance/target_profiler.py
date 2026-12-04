"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: CSRFTargetProfiler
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
from crossforge.core.models import CSRFBaseline, Endpoint, ProtectionModel, ScanConfig, TokenAnalysis
from crossforge.engines.analysis.origin_validator import CSRFProtectionModelDetector

class CSRFTargetProfiler:
    """
    Characterises the target's CSRF protection posture before expensive testing.
    Returns strategy: LENIENT | MODERATE | HARDENED.
    Mirrors LDAPi's TargetProfilerEngine adapted to CSRF context.
    """
    @dataclass
    class Profile:
        samesite_strict:   bool = False
        samesite_lax:      bool = False
        samesite_none:     bool = False
        checks_origin:     bool = False
        checks_referer:    bool = False
        token_present:     bool = False
        token_validated:   bool = False
        strategy:          str  = "MODERATE"
        protection_model:  str  = ProtectionModel.UNKNOWN.value
        bypass_order:      List[str] = field(default_factory=list)

    def __init__(self, client: HTTPClient, cfg: ScanConfig):
        self._client = client
        self._cfg    = cfg

    def profile(self, ep: Endpoint, baseline: CSRFBaseline) -> "CSRFTargetProfiler.Profile":
        p = self.Profile()
        tk = baseline.token_analysis
        ck = baseline.cookie_analysis
        p.token_present = tk.present if tk else False
        for c in ck:
            ss = (c.samesite or "").lower()
            if ss == "strict": p.samesite_strict = True
            elif ss == "lax":  p.samesite_lax    = True
            elif ss == "none": p.samesite_none    = True

        if self._cfg.passive_validation_mode:
            p.checks_origin = True
        else:
            # Quick origin probe
            resp_origin = self._client.post(
                ep.url,
                data={k: "test" for k in ep.params[:2]},
                headers={"Origin": self._cfg.attacker_origin,
                         "Referer": self._cfg.attacker_origin + "/forge"},
                pool="tier0",
            )
            if resp_origin and baseline.status == resp_origin.status_code:
                p.checks_origin = False
            else:
                p.checks_origin = True

        # Protection model
        # Fix 14: use a named stub instead of a fragile anonymous type() class
        class _RespStub:
            def __init__(self):
                self.headers: Dict[str, str] = {}
                self.text    = baseline.body
                self.cookies: Dict[str, str] = {}
        model, bypass_order = CSRFProtectionModelDetector.detect(
            _RespStub(), tk or TokenAnalysis(False), ck)
        p.protection_model = model
        p.bypass_order     = bypass_order

        # Strategy
        defenses = sum([p.samesite_strict, p.checks_origin, p.token_present])
        if defenses == 0:     p.strategy = "LENIENT"
        elif defenses >= 2:   p.strategy = "HARDENED"
        else:                 p.strategy = "MODERATE"
        return p
