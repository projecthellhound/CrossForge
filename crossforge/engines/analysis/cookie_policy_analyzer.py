"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: _analyse_cookies, _classify_response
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
from crossforge.core.utils import _AUTH_FAIL_RE
from crossforge.core.utils import _AUTH_SUCCESS_RE
from crossforge.core.models import CSRFBaseline, CookieAnalysis

def _analyse_cookies(response: requests.Response) -> List[CookieAnalysis]:
    result = []
    for hv in response.raw.headers.getlist("set-cookie") if hasattr(response.raw, 'headers') else []:
        parts = [p.strip() for p in hv.split(";")]
        name  = parts[0].split("=")[0].strip() if parts else "unknown"
        attrs = {}
        for p in parts[1:]:
            kv = p.split("=", 1)
            attrs[kv[0].strip().lower()] = kv[1].strip() if len(kv) > 1 else True
        result.append(CookieAnalysis(
            name      = name,
            samesite  = attrs.get("samesite"),
            secure    = "secure" in attrs,
            http_only = "httponly" in attrs,
            domain    = attrs.get("domain"),
        ))
    return result


def _classify_response(resp: requests.Response, baseline: CSRFBaseline) -> str:
    if resp is None: return "STATIC"
    body = resp.text or ""
    if resp.status_code in (301, 302, 303, 307, 308): return "REDIRECT"
    if resp.status_code in (403, 401):                return "REJECTED"
    if resp.status_code >= 500:                       return "ERROR"
    if _AUTH_SUCCESS_RE.search(body): return "AUTH_SUCCESS"
    if _AUTH_FAIL_RE.search(body):    return "AUTH_FAIL"
    if baseline.has_form and not re.search(r"<form[\s>]", body, re.I): return "FORM_ABSENT"
    return "STATIC"
