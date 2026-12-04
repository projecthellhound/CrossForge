"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: StaticCrawler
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
from crossforge.core.logging_utils import info
from crossforge.core.models import Endpoint, ScanConfig
from crossforge.core.utils import classify_path_heuristics


# --- restored module-level constants (auto-wired) ---
_STATIC_EXT_RE = re.compile(
    r'\.(js|css|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|map|pdf|zip|mp4|mp3)$', re.I)

class StaticCrawler:
    """
    Crawls target for form-based state-changing endpoints.
    Mirrors LDAPi's StaticCrawler with CSRF-specific form extraction.
    """
    def __init__(self, cfg: ScanConfig, client: HTTPClient):
        self._cfg      = cfg
        self._client   = client
        self._target   = cfg.target.rstrip("/")
        self._seen:    Set[str] = set()
        self._last_html: str = ""   # preserved for SPA detection by _phase1_discovery

    def _normalise(self, url: str) -> Optional[str]:
        try:
            p = urlparse(urljoin(self._target, url))
            if p.scheme not in ("http","https"): return None
            tp = urlparse(self._target)
            if p.netloc.lower() != tp.netloc.lower(): return None
            path = p.path.rstrip("/") or "/"
            if _STATIC_EXT_RE.search(path): return None
            return urlunparse((p.scheme, p.netloc.lower(), path, "","",""))
        except Exception:
            return None

    def _extract_forms(self, base: str, html: str) -> List[Endpoint]:
        eps: List[Endpoint] = []
        if _BS4_OK:
            try:
                soup = BeautifulSoup(html, "html.parser")
                for form in soup.find_all("form"):
                    action = form.get("action","")
                    method = form.get("method","GET").upper()
                    if method not in ("POST","GET","PUT","DELETE"): method = "POST"
                    url    = self._normalise(urljoin(base, action)) or base
                    params = [i.get("name","") for i in form.find_all(["input","select","textarea"]) if i.get("name")]
                    params = [p for p in params if p]
                    if not params: continue
                    csrf_d = {}
                    for inp in form.find_all("input", {"type":"hidden"}):
                        n, v = inp.get("name",""), inp.get("value","")
                        if n: csrf_d[n] = v
                    dflts = {}
                    for inp in form.find_all(["input","select"]):
                        n = inp.get("name","")
                        if n: dflts[n] = inp.get("value","") or ""
                    heur_info = classify_path_heuristics(url, method)
                    is_login = bool(
                        heur_info["is_login"]
                        or any(p.lower() in ("password","pass","pwd") for p in params))
                    is_auth = bool(
                        heur_info["is_auth"]
                        or any(p.lower() in ("password","pass","pwd") for p in params))
                    risk = 40 if is_login else (25 if is_auth else 15)
                    if method in ("POST","PUT","DELETE"): risk += 10
                    eps.append(Endpoint(
                        url=url, method=method, params=params,
                        body_params=dflts, default_data={**csrf_d, **dflts},
                        source="form", is_auth_ep=is_auth, is_login_ep=is_login,
                        csrf_risk=risk,
                    ))
            except Exception:
                pass
        return eps

    def crawl(self) -> List[Endpoint]:
        queue    = [self._target]
        self._seen = {self._target}
        all_eps: List[Endpoint] = []
        pages    = 0
        depth_m: Dict[str, int] = {self._target: 0}

        while queue and pages < self._cfg.crawl_limit:
            url   = queue.pop(0)
            depth = depth_m.get(url, 0)
            if depth > self._cfg.depth: continue
            resp = self._client.get(url)
            if resp is None: continue
            ct = resp.headers.get("Content-Type","")
            if "text/html" not in ct: continue
            html  = resp.text or ""
            pages += 1
            # Preserve root page HTML for SPA detection in _phase1_discovery
            if pages == 1:
                self._last_html = html
            for ep in self._extract_forms(url, html):
                all_eps.append(ep)
            # Queue links
            for m in re.finditer(r'(?:href|action)=["\']([^"\']+)["\']', html, re.I):
                link = self._normalise(urljoin(url, m.group(1)))
                if link and link not in self._seen:
                    self._seen.add(link)
                    depth_m[link] = depth + 1
                    queue.append(link)

        # Note: if crawl found no form endpoints, SPADiscoveryEngine takes over
        # in _phase1_discovery. Do NOT insert fake fallback endpoints here —
        # they waste budget and produce false "0 baselines" results.
        info(f"  Crawl: {pages} pages → {len(all_eps)} form-based endpoint(s)")
        return all_eps
