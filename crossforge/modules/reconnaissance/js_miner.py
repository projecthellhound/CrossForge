"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: JavaScriptAPIMiner, JSMiningIntegrator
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
from crossforge.core.logging_utils import info, vprint
from crossforge.core.models import Endpoint, MinedEndpoint

class JavaScriptAPIMiner:
    """
    Mines JavaScript bundles for API endpoints using 5 pattern families.
    Pattern 1: fetch()   Pattern 2: axios    Pattern 3: $.ajax
    Pattern 4: Angular   Pattern 5: React useEffect
    """

    # Pattern 1: Fetch API
    _P1_FETCH = re.compile(
        r"""fetch\s*\(\s*['"`]([^'"`\s]{3,200})['"`]\s*,\s*\{[^}]{0,400}?method\s*:\s*['"`](GET|POST|PUT|DELETE|PATCH)['"`]""",
        re.S | re.I
    )
    # Pattern 1b: fetch with no options (GET implied)
    _P1B_FETCH = re.compile(
        r"""fetch\s*\(\s*['"`]([/][^'"`\s]{2,150})['"`]\s*\)""", re.I
    )
    # Pattern 2: Axios
    _P2_AXIOS = re.compile(
        r"""axios\s*\.\s*(get|post|put|delete|patch)\s*\(\s*['"`]([^'"`\s]{3,200})['"`]""",
        re.I
    )
    # Pattern 3: jQuery AJAX
    _P3_JQ = re.compile(
        r"""\$\s*\.\s*ajax\s*\(\s*\{[^}]{0,500}?url\s*:\s*['"`]([^'"`\s]{3,200})['"`][^}]{0,300}?type\s*:\s*['"`](GET|POST|PUT|DELETE)['"`]""",
        re.S | re.I
    )
    # Pattern 3b: $.post / $.get shortcuts
    _P3B_JQ  = re.compile(
        r"""\$\s*\.\s*(post|get)\s*\(\s*['"`]([^'"`\s]{3,200})['"`]""", re.I
    )
    # Pattern 4: Angular HttpClient
    _P4_NG = re.compile(
        r"""this\s*\.\s*http\s*\.\s*(get|post|put|delete|patch)\s*(?:<[^>]+>)?\s*\(\s*['"`]([^'"`\s]{3,200})['"`]""",
        re.I
    )
    # Pattern 5: React useEffect + fetch
    _P5_REACT = re.compile(
        r"""useEffect\s*\(\s*\(\s*\)\s*=>\s*\{[^}]{0,500}?fetch\s*\(\s*['"`]([^'"`\s]{3,200})['"`]""",
        re.S | re.I
    )

    # Payload parameter extraction
    _BODY_PARAMS = re.compile(
        r"""(?:body|data|payload)\s*:\s*(?:JSON\.stringify\s*\()?\s*\{([^}]{0,400})\}""",
        re.S | re.I
    )
    _PARAM_KEY = re.compile(r"""['"]?(\w+)['"]?\s*:""")

    # Auth header detection
    _AUTH_HDR = re.compile(
        r"""[Aa]uthorization|[Xx]-[Aa][Pp][Ii]-[Kk]ey|[Bb]earer""", re.I
    )

    @classmethod
    def mine(cls, js_content: str, base_url: str = "") -> List[MinedEndpoint]:
        """Extract all API endpoints from JavaScript source."""
        results: Dict[str, MinedEndpoint] = {}

        def _add(ep: str, method: str, ctx: str = "", confidence: float = 0.7) -> None:
            method = method.upper()
            if not ep.startswith(("/", "http")):
                return
            if len(ep) > 300 or "\n" in ep:
                return
            key = f"{method}:{ep}"
            if key not in results:
                params = cls._extract_params(ctx)
                auth   = bool(cls._AUTH_HDR.search(ctx)) if ctx else False
                results[key] = MinedEndpoint(
                    endpoint       = ep,
                    method         = method,
                    required_params= params,
                    auth_required  = auth,
                    confidence     = confidence,
                    source_context = ctx[:120],
                )

        # P1: fetch
        for m in cls._P1_FETCH.finditer(js_content):
            _add(m.group(1), m.group(2), js_content[max(0,m.start()-200):m.end()+200], 0.88)

        # P1b: fetch GET implied
        for m in cls._P1B_FETCH.finditer(js_content):
            _add(m.group(1), "GET", "", 0.6)

        # P2: axios
        for m in cls._P2_AXIOS.finditer(js_content):
            method, ep = m.group(1), m.group(2)
            _add(ep, method, js_content[max(0,m.start()-200):m.end()+200], 0.90)

        # P3: $.ajax
        for m in cls._P3_JQ.finditer(js_content):
            _add(m.group(1), m.group(2), js_content[max(0,m.start()-200):m.end()+200], 0.82)

        # P3b: $.post/$.get
        for m in cls._P3B_JQ.finditer(js_content):
            _add(m.group(2), m.group(1), "", 0.75)

        # P4: Angular HttpClient
        for m in cls._P4_NG.finditer(js_content):
            _add(m.group(2), m.group(1),
                 js_content[max(0,m.start()-200):m.end()+200], 0.85)

        # P5: React useEffect
        for m in cls._P5_REACT.finditer(js_content):
            _add(m.group(1), "GET", "", 0.65)

        return list(results.values())

    @classmethod
    def _extract_params(cls, ctx: str) -> List[str]:
        """Extract parameter names from body/data literal in JS context."""
        m = cls._BODY_PARAMS.search(ctx)
        if not m: return []
        body_str = m.group(1)
        return [k.strip() for k in cls._PARAM_KEY.findall(body_str)][:8]


class JSMiningIntegrator:
    """
    Fetches JS bundles referenced in HTML and runs JavaScriptAPIMiner.
    Converts MinedEndpoints to proper Endpoint objects.
    """
    _JS_SRC_RE   = re.compile(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', re.I)
    _MAX_BUNDLES = 8
    _MAX_BUNDLE_SIZE_BYTES = 2 * 1024 * 1024  # 2MB cap per bundle

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def mine_from_page(self, html: str, page_url: str) -> List[Endpoint]:
        """Extract JS URLs from HTML, fetch each bundle, mine for APIs."""
        if not self._cfg.js_mine:
            return []

        js_urls  = self._extract_js_urls(html, page_url)
        mined_eps: List[MinedEndpoint] = []

        for js_url in js_urls[:self._MAX_BUNDLES]:
            vprint(f"[JSMine] Fetching bundle: {js_url[:70]}")
            try:
                resp = self._client.get(js_url, pool="tier0")
                if not resp or resp.status_code != 200: continue
                content = resp.text or ""
                if len(content) > self._MAX_BUNDLE_SIZE_BYTES:
                    content = content[:self._MAX_BUNDLE_SIZE_BYTES]
                found = JavaScriptAPIMiner.mine(content, self._cfg.target)
                mined_eps.extend(found)
            except Exception as exc:
                vprint(f"[JSMine] Error on {js_url[:50]}: {exc}")

        # Also mine inline scripts
        inline_scripts = re.findall(r'<script[^>]*>(.*?)</script>', html, re.S | re.I)
        for script in inline_scripts:
            if len(script) > 200:
                found = JavaScriptAPIMiner.mine(script, self._cfg.target)
                mined_eps.extend(found)

        eps = self._convert(mined_eps)
        if eps:
            info(f"  [JSMine] Discovered {len(eps)} API endpoint(s) from JavaScript")
        return eps

    def _extract_js_urls(self, html: str, base: str) -> List[str]:
        urls = []
        for m in self._JS_SRC_RE.finditer(html):
            src = m.group(1)
            if src.startswith("//"):
                parsed = urlparse(base)
                src = f"{parsed.scheme}:{src}"
            elif not src.startswith("http"):
                src = urljoin(base, src)
            # Skip CDN/vendor bundles
            if any(x in src for x in ("cdn.", "googleapis", "jquery.min", "bootstrap")):
                continue
            urls.append(src)
        return list(dict.fromkeys(urls))  # Deduplicate preserving order

    def _convert(self, mined: List[MinedEndpoint]) -> List[Endpoint]:
        eps: List[Endpoint] = []
        target_parsed = urlparse(self._cfg.target)
        for m in mined:
            # Resolve relative URLs
            ep_url = m.endpoint
            if ep_url.startswith("/"):
                ep_url = f"{target_parsed.scheme}://{target_parsed.netloc}{ep_url}"
            elif not ep_url.startswith("http"):
                continue

            # Only include same-origin or explicitly allowed
            ep_parsed = urlparse(ep_url)
            if ep_parsed.netloc and ep_parsed.netloc != target_parsed.netloc:
                continue

            p = urlparse(ep_url)
            risk = 65
            if m.method in ("POST", "PUT", "DELETE", "PATCH"): risk += 15
            if any(kw in ep_url.lower() for kw in ("admin","delete","transfer","payment")): risk += 10

            eps.append(Endpoint(
                url       = urlunparse(p._replace(query="", fragment="")),
                method    = m.method,
                params    = m.required_params + m.optional_params,
                source    = "js_mine",
                is_auth_ep= m.auth_required,
                csrf_risk = min(risk, 95),
            ))
        return eps
