"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: SPADiscoveryEngine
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
from crossforge.core.logging_utils import info, ok, vprint, warn
from crossforge.core.models import Endpoint


# --- restored module-level constants (auto-wired) ---
_JS_API_RE = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|patch|delete)|(?:\$|jQuery)\.(?:ajax|post|get))\s*\(
        \s*[`"']([/][^`"'\s)]{2,})[`"']""",
    re.X | re.I,
)

_JS_ROUTE_RE = re.compile(
    r"""(?:path|route|url|endpoint|href)\s*[:=]\s*[`"']([/][a-zA-Z0-9/_\-:{}]+)[`"']""",
    re.I,
)

_JS_API_V_RE = re.compile(r"""/api(?:/v\d+)?/[a-zA-Z0-9/_\-]+""", re.I)

_OPENAPI_PATHS = [
    "/api-docs", "/api-docs/", "/swagger.json", "/swagger/v1/swagger.json",
    "/openapi.json", "/openapi.yaml", "/v1/api-docs", "/v2/api-docs",
    "/v3/api-docs", "/api/swagger.json", "/api/openapi.json",
    "/swagger-ui.html", "/api/docs", "/docs/api.json",
]

class SPADiscoveryEngine:
    """
    Discovers real endpoints from JavaScript-rendered single-page applications.

    Strategy (in priority order):
    1. Detect SPA markers in the root HTML
    2. Fetch all <script src="..."> JS bundles, mine API paths via regex
    3. Probe common OpenAPI/Swagger spec locations
    4. Import all paths from discovered OpenAPI specs
    5. Probe common REST API patterns with HEAD requests
    6. Synthesise Endpoint objects with correct method/risk scoring
    """

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    # ── SPA detection ─────────────────────────────────────────────────────

    @staticmethod
    def is_spa(html: str) -> bool:
        markers = (
            r"<app-root", r"ng-app", r"data-reactroot", r'id=["\']root["\']',
            r"__NEXT_DATA__", r"window\.__nuxt__", r"<router-view",
            r"angular\.module", r"ReactDOM\.render", r"createApp\(",
        )
        return any(re.search(m, html, re.I) for m in markers)

    # ── JavaScript bundle mining ──────────────────────────────────────────

    def _get_script_urls(self, base_url: str, html: str) -> List[str]:
        found: List[str] = []
        for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I):
            src = m.group(1)
            if src.startswith("http"):
                found.append(src)
            elif src.startswith("//"):
                found.append("https:" + src)
            else:
                found.append(urljoin(base_url, src))
        return found

    def _mine_js(self, js_url: str) -> Set[str]:
        paths: Set[str] = set()
        try:
            resp = self._client.get(js_url, pool="tier0")
            if resp is None or not resp.text:
                return paths
            text = resp.text
            for m in _JS_API_RE.finditer(text):
                paths.add(m.group(1))
            for m in _JS_ROUTE_RE.finditer(text):
                p = m.group(1)
                if any(kw in p.lower() for kw in
                       ("/api/", "/rest/", "/user", "/account", "/admin",
                        "/order", "/payment", "/auth", "/login", "/register")):
                    paths.add(p)
            for m in _JS_API_V_RE.finditer(text):
                paths.add(m.group(0))
            vprint(f"[SPA] Mined {len(paths)} path(s) from {js_url[:60]}")
        except Exception as exc:
            vprint(f"[SPA] JS mine error {js_url[:50]}: {exc}")
        return paths

    # ── OpenAPI/Swagger import ─────────────────────────────────────────────

    def _probe_openapi(self) -> List[Tuple[str, str]]:
        """Return list of (path, method) from any discovered OpenAPI spec."""
        results: List[Tuple[str, str]] = []
        base = self._cfg.target
        for spec_path in _OPENAPI_PATHS:
            url = base + spec_path
            try:
                resp = self._client.get(url, pool="tier0")
                if resp is None or resp.status_code != 200:
                    continue
                ct = resp.headers.get("Content-Type", "")
                if "json" not in ct and "yaml" not in ct and spec_path.endswith(".html"):
                    # Swagger UI HTML — check for embedded spec URL
                    m = re.search(r'url\s*:\s*["\']([^"\']+\.json)["\']', resp.text or "")
                    if m:
                        spec_url = urljoin(url, m.group(1))
                        resp = self._client.get(spec_url, pool="tier0")
                        if resp is None or resp.status_code != 200:
                            continue
                if "json" in resp.headers.get("Content-Type", "") or resp.text.strip().startswith("{"):
                    try:
                        spec = json.loads(resp.text)
                    except Exception:
                        continue
                    paths = spec.get("paths", {})
                    for api_path, methods in paths.items():
                        for method in methods:
                            if method.upper() in ("GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"):
                                results.append((api_path, method.upper()))
                    if results:
                        ok(f"[SPA] OpenAPI spec found at {spec_path} — "
                           f"{len(results)} endpoint(s) imported")
                        return results
            except Exception:
                pass
        return results

    # ── REST probe fallback ───────────────────────────────────────────────

    def _probe_rest_paths(self) -> List[Tuple[str, str]]:
        """Probe common REST paths; return those that respond 2xx/3xx/401/403."""
        alive: List[Tuple[str, str]] = []
        base = self._cfg.target
        for path in self._cfg.rest_probe_paths:
            if not self._budget_ok():
                break
            url = base + path
            try:
                resp = self._client.get(url, pool="tier0")
                if resp is not None and resp.status_code < 500:
                    alive.append((path, "GET"))
                    vprint(f"[SPA] REST probe alive: GET {path} → {resp.status_code}")
            except Exception:
                pass
        return alive

    def _budget_ok(self) -> bool:
        return self._client._budget.acquire_tier0()

    # ── Main discover() ───────────────────────────────────────────────────

    def discover(self, html: str, base_url: str) -> List["Endpoint"]:
        """
        Full SPA discovery pipeline. Returns synthesised Endpoint objects.
        Called from Phase 1 when the crawl yields fewer than MIN_EP meaningful endpoints.
        """
        all_paths: Dict[str, str] = {}  # path → preferred method

        # Step 1: Mine JavaScript bundles
        script_urls = self._get_script_urls(base_url, html)
        info(f"[SPA] Detected SPA — mining {len(script_urls)} JS bundle(s)")
        for js_url in script_urls[:8]:   # cap at 8 bundles
            for p in self._mine_js(js_url):
                all_paths[p] = "POST" if any(
                    kw in p.lower() for kw in
                    ("/login", "/register", "/create", "/update", "/delete",
                     "/change", "/submit", "/order", "/pay", "/basket", "/feedback")
                ) else "GET"

        # Step 2: OpenAPI spec import (overrides JS-mined methods)
        openapi_eps = self._probe_openapi()
        for path, method in openapi_eps:
            all_paths[path] = method

        # Step 3: REST probe fallback if we still have very few endpoints
        if len(all_paths) < 5:
            warn("[SPA] JS mining + OpenAPI found few endpoints — probing common REST paths")
            for path, method in self._probe_rest_paths():
                all_paths.setdefault(path, method)

        # Step 4: Convert to Endpoint objects
        endpoints: List[Endpoint] = []
        seen: Set[str] = set()
        for path, method in all_paths.items():
            url = urljoin(base_url, path) if not path.startswith("http") else path
            # v3.0: assign risk based on URL pattern for proper prioritisation
            _u = url.lower()
            _risk = 30  # base risk for discovered REST endpoints
            if any(k in _u for k in ("login","auth","password","account","signin","signup")):
                _risk = 70
            elif any(k in _u for k in ("admin","transfer","payment","order","billing","charge")):
                _risk = 80
            elif any(k in _u for k in ("user","profile","settings","email","update","change")):
                _risk = 55
            elif any(k in _u for k in ("api","rest","v1","v2","v3","graphql")):
                _risk = 40
            ep = Endpoint(
                url=url,
                method=method,
                params=[],
                source="spa_discovery",
                csrf_risk=_risk,
            )
            if ep.key not in seen:
                seen.add(ep.key)
                endpoints.append(ep)

        ok(f"[SPA] Discovery complete — {len(endpoints)} endpoint(s) found")
        return endpoints
