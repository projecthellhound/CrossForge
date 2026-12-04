"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: ExternalEndpointLoader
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
from crossforge.core.logging_utils import C, color, info, tprint
from crossforge.core.models import Endpoint, ScanConfig
from crossforge.core.utils import classify_path_heuristics


# --- restored module-level constants (auto-wired) ---
_STATIC_EXT_LOADER_RE = re.compile(
    r'\.(js|css|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|map|pdf|zip|mp4|mp3)$', re.I)

_MEDIA_PATH_LOADER_RE = re.compile(
    r'^/(?:img|image|images|media|thumb|upload|cdn|files|public|static|assets|fonts|dist)/', re.I)

_HIGH_RISK_CSRF_RE = re.compile(
    r"password|transfer|payment|account|admin|email|profile|delete|update|change|"
    r"submit|order|checkout|confirm|reset|enable|disable|approve|reject", re.I)

class ExternalEndpointLoader:
    """
    Loads endpoints from JSON file — ported from HELLHOUND CMDinj v5.5.
    Supports: bare array · {endpoints:[]} · {label:path} · OpenAPI paths.
    Fatal exit on: file missing · JSON error · zero valid endpoints.
    """
    def __init__(self, cfg: ScanConfig): self._cfg = cfg

    def load(self) -> List[Endpoint]:
        ep_file = self._cfg.endpoints_file
        if not ep_file: return []
        resolved = self._resolve(ep_file)
        if not resolved:
            tprint(color(f"[FATAL] --endpoints: file not found: {ep_file!r}", C.BRED + C.BOLD))
            sys.exit(1)
        try:
            with open(resolved, encoding="utf-8") as fh:
                raw = json.loads(fh.read().strip())
        except json.JSONDecodeError as exc:
            tprint(color(f"[FATAL] JSON parse error at line {exc.lineno}: {exc.msg}", C.BRED + C.BOLD))
            sys.exit(1)
        target_url = self._cfg.target
        raw_entries: List[Any] = []
        if isinstance(raw, list):
            raw_entries = raw
        elif isinstance(raw, dict):
            target_url = raw.get("target", target_url)
            entries = raw.get("endpoints")
            if entries and isinstance(entries, list):
                raw_entries = entries
            else:
                tprint(color(
                    f"[FATAL] Unrecognised JSON structure in '{ep_file}'. "
                    "Expected a plain list `[{\"url\": ...}]` or a dictionary containing an \"endpoints\" list key.",
                    C.BRED + C.BOLD
                ))
                sys.exit(1)
        else:
            tprint(color(f"[FATAL] Unrecognised JSON format in '{ep_file}'. Expected a list or dictionary.", C.BRED + C.BOLD))
            sys.exit(1)

        if not raw_entries:
            tprint(color(f"[FATAL] No endpoints found in JSON file '{ep_file}'.", C.BRED + C.BOLD))
            sys.exit(1)
        eps = []
        for entry in raw_entries:
            ep = self._normalize(entry, target_url)
            if ep: eps.append(ep)
        if not eps:
            tprint(color("[FATAL] All entries filtered (404s, static assets).", C.BRED + C.BOLD))
            sys.exit(1)
        info(f"  [Loader] {len(eps)} endpoint(s) from {resolved}")
        return eps


    def _resolve(self, fn: str) -> Optional[str]:
        for candidate in [fn, os.path.join(os.getcwd(), os.path.basename(fn)),
                          os.path.join(self._cfg.output_dir, os.path.basename(fn))]:
            c = os.path.realpath(candidate)
            if os.path.isfile(c): return c
        return None

    def _normalize(self, e: Any, target: Optional[str]) -> Optional[Endpoint]:
        if not isinstance(e, dict): return None
        url = (e.get("url") or e.get("endpoint") or e.get("path") or "").strip()
        if not url: return None
        if not url.startswith("http"):
            base = (target or "").rstrip("/")
            url  = base + ("" if url.startswith("/") else "/") + url.lstrip("/")
        p = urlparse(url)
        if _STATIC_EXT_LOADER_RE.search(p.path): return None
        if _MEDIA_PATH_LOADER_RE.search(p.path):  return None
        url_clean = urlunparse(p._replace(query="", fragment=""))
        method = (e.get("method") or "GET")
        if isinstance(method, list): method = method[0] if method else "GET"
        method = str(method).upper()
        if method not in ("GET","POST","PUT","PATCH","DELETE"): method = "GET"
        params_raw = e.get("params") or e.get("parameters") or {}
        params: List[str] = []
        if isinstance(params_raw, dict):
            params = list(params_raw.keys())
        elif isinstance(params_raw, list):
            for item in params_raw:
                if isinstance(item, dict): params.append(item.get("name",""))
                elif isinstance(item, str): params.append(item)
        params = [p for p in params if p]
        heur_info = classify_path_heuristics(url_clean, method)
        if not params:
            params = ["username","password","email"] if heur_info["is_auth"] else ["data","value"]
        
        default_data = {}
        if isinstance(params_raw, dict):
            for k, v in params_raw.items():
                if isinstance(v, (str, int, float, bool)):
                    default_data[k] = str(v)
                else:
                    default_data[k] = f"val_{k}"
        if not default_data and params:
            default_data = {p: f"val_{p}" for p in params}

        risk = min(10 + sum(5 for pp in params if _HIGH_RISK_CSRF_RE.search(pp)), 90)
        return Endpoint(
            url=url_clean, method=method, params=params,
            source=str(e.get("source","external")),
            is_auth_ep=heur_info["is_auth"],
            is_login_ep=heur_info["is_login"],
            csrf_risk=risk,
            default_data=default_data,
        )
