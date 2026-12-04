"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: ContentTypeBypassDetector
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

class ContentTypeBypassDetector:
    """
    v3.0: Tests whether switching content type bypasses CSRF validation.

    Real vulnerability: App validates CSRF on application/x-www-form-urlencoded
    but not on application/json — attacker sends JSON and bypasses the check.
    """

    _CONTENT_TYPES = [
        ("application/json",                  "json"),
        ("application/x-www-form-urlencoded", "form"),
        ("text/plain",                        "text_plain"),
        ("application/xml",                   "xml"),
        ("multipart/form-data",               "multipart"),
    ]

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def test(self, ep: "Endpoint", baseline: "CSRFBaseline") -> Optional[Dict]:
        """
        Returns a finding dict if content-type bypass is detected, else None.
        We test each content type WITHOUT a CSRF token and check if server accepts.
        """
        results: Dict[str, int] = {}

        for ct, label in self._CONTENT_TYPES:
            if not self._client._budget.acquire_token():
                break
            try:
                payload = {p: "ct_bypass_test" for p in (ep.params or ["data"])[:4]}

                if label == "json":
                    r = self._client.request(
                        ep.method, ep.url,
                        headers={"Content-Type": ct, "Origin": self._cfg.attacker_origin},
                        json_body=payload, pool="token")
                else:
                    r = self._client.request(
                        ep.method, ep.url,
                        headers={"Content-Type": ct, "Origin": self._cfg.attacker_origin},
                        data=payload, pool="token")

                if r:
                    results[label] = r.status_code
            except Exception:
                pass

        if not results:
            return None

        # Find content types that bypass (accepted without token)
        bypassed = {ct: code for ct, code in results.items()
                    if code in (200, 201, 302, 204)}

        # Find content types that are properly rejected
        protected = {ct: code for ct, code in results.items()
                     if code in (400, 401, 403, 422)}

        if bypassed and protected:
            # Partial protection = bypass exists
            return {
                "bypassed_types": bypassed,
                "protected_types": protected,
                "finding_type": FindingType.CONTENT_TYPE_JSON_BYPASS.value,
                "severity": "HIGH",
                "description": (
                    f"CSRF validation enforced for {list(protected.keys())} "
                    f"but bypassed via {list(bypassed.keys())}. "
                    f"Attacker can switch content type to skip CSRF check."
                ),
            }
        return None
