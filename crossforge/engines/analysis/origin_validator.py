"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: CSRFProtectionModelDetector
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
from crossforge.core.models import CookieAnalysis, ProtectionModel, TokenAnalysis

class CSRFProtectionModelDetector:
    """
    Detects the specific CSRF protection model in use.
    Goes beyond framework detection to determine which bypass techniques to try first.
    """
    _BYPASS_ORDER: Dict[str, List[str]] = {
        ProtectionModel.SYNCHRONISER_TOKEN.value: [
            "random_token", "empty_token", "wrong_session_token",
            "reused_token", "json_csrf", "content_type_text",
        ],
        ProtectionModel.DOUBLE_SUBMIT.value: [
            "cookie_token_mismatch", "json_csrf", "subdomain_cookie",
            "null_origin", "content_type_text",
        ],
        ProtectionModel.SAMESITE_ONLY.value: [
            "navigation_bypass", "null_origin", "subdomain_cookie",
            "subresource_bypass", "json_csrf",
        ],
        ProtectionModel.CUSTOM_HEADER.value: [
            "missing_header", "wrong_header_value",
            "json_csrf", "content_type_text",
        ],
        ProtectionModel.ORIGIN_CHECK.value: [
            "null_origin", "subdomain_origin", "spoofed_origin",
            "no_referer", "json_csrf",
        ],
        ProtectionModel.NO_PROTECTION.value: [
            "direct_forge", "any_origin", "json_csrf",
        ],
    }

    @classmethod
    def detect(cls, resp: requests.Response, token_info: TokenAnalysis,
               cookie_info: List[CookieAnalysis]) -> Tuple[str, List[str]]:
        hdrs = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        body = (resp.text or "")[:3000]
        # Fix 4: join cookie NAMES (not samesite values) so XSRF-TOKEN pattern can match
        ckv  = "; ".join(c.name for c in cookie_info)

        if token_info.present:
            # Check if it's double-submit (token also in cookie)
            if re.search(r"XSRF-TOKEN|csrf.*cookie", ckv, re.I):
                model = ProtectionModel.DOUBLE_SUBMIT.value
            elif re.search(r"X-Requested-With|X-CSRF", hdrs, re.I):
                model = ProtectionModel.CUSTOM_HEADER.value
            else:
                model = ProtectionModel.SYNCHRONISER_TOKEN.value
        elif any(c.samesite and c.samesite.lower() in ("strict", "lax") for c in cookie_info):
            model = ProtectionModel.SAMESITE_ONLY.value
        elif re.search(r"Vary.*Origin|Access-Control-Allow-Origin", hdrs, re.I):
            model = ProtectionModel.ORIGIN_CHECK.value
        else:
            model = ProtectionModel.NO_PROTECTION.value

        bypass_order = cls._BYPASS_ORDER.get(model, cls._BYPASS_ORDER[ProtectionModel.NO_PROTECTION.value])
        return model, bypass_order
