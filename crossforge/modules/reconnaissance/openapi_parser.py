"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: OpenAPISpecParser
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
from crossforge.core.logging_utils import info, warn
from crossforge.core.models import Endpoint

class OpenAPISpecParser:
    """
    Parses OpenAPI v2 (Swagger) and v3 specifications.
    Discovers all state-changing endpoints, security schemes, and response schemas.
    Common discovery paths: /openapi.json, /swagger.json, /api/docs, /api-docs
    """
    _COMMON_PATHS = [
        "/openapi.json", "/api/openapi.json", "/openapi.yaml",
        "/swagger.json", "/swagger/v1/swagger.json",
        "/api-docs", "/api/docs", "/api/swagger.json",
        "/v1/api-docs", "/v2/api-docs", "/v3/api-docs",
    ]
    _STATE_METHODS  = {"post", "put", "patch", "delete"}
    _SUCCESS_CODES  = {"200", "201", "204", "302"}

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def discover_and_load(self) -> List["Endpoint"]:
        """Try common spec paths + configured openapi_url."""
        spec_url = self._cfg.openapi_url
        eps: List[Endpoint] = []

        urls_to_try = []
        if spec_url:
            urls_to_try.append(spec_url)
        base = self._cfg.target.rstrip("/")
        urls_to_try.extend(base + p for p in self._COMMON_PATHS)

        for url in urls_to_try:
            spec = self._fetch_spec(url)
            if spec:
                parsed = self._parse(spec)
                if parsed:
                    info(f"  [OpenAPI] Loaded {len(parsed)} endpoint(s) from {url}")
                    eps = parsed
                    break
        return eps

    def _fetch_spec(self, url: str) -> Optional[Dict]:
        try:
            resp = self._client.get(url, pool="tier0")
            if not resp or resp.status_code != 200: return None
            ct = resp.headers.get("Content-Type", "")
            if "json" in ct or url.endswith(".json"):
                return resp.json()
            if "yaml" in ct or url.endswith((".yaml", ".yml")):
                try:
                    import yaml
                    return yaml.safe_load(resp.text)
                except ImportError:
                    warn("[OpenAPI] Missing optional dependency 'pyyaml'. YAML OpenAPI spec parsing might fail or fall back.")
                    warn("[OpenAPI] Action: Run 'pip install pyyaml' to enable full YAML spec parsing support.")
                    return self._yaml_fallback(resp.text)
        except Exception:
            return None

    @staticmethod
    def _yaml_fallback(text: str) -> Optional[Dict]:
        """If PyYAML unavailable, only parse JSON-compatible spec."""
        try:
            return json.loads(text)  # Some "yaml" specs are valid JSON
        except Exception:
            return None

    def _parse(self, spec: Dict) -> List[Endpoint]:
        eps: List[Endpoint] = []
        # Detect OpenAPI version
        version = spec.get("openapi", spec.get("swagger", ""))
        paths   = spec.get("paths", {})
        base    = self._cfg.target.rstrip("/")
        servers = spec.get("servers", [{}])
        if servers and isinstance(servers, list) and servers[0].get("url"):
            srv = servers[0]["url"]
            if srv.startswith("http"):
                base = srv.rstrip("/")

        for path, path_item in paths.items():
            if not isinstance(path_item, dict): continue
            for method, op in path_item.items():
                if method.lower() not in ("get","post","put","patch","delete","head"): continue
                if not isinstance(op, dict): continue
                if op.get("deprecated"): continue

                url = base + path

                # Extract parameters
                params: List[str] = []
                for param in op.get("parameters", []):
                    if isinstance(param, dict):
                        name = param.get("name")
                        if name: params.append(str(name))

                # Extract body params (OpenAPI v3)
                req_body = op.get("requestBody", {})
                if isinstance(req_body, dict):
                    content = req_body.get("content", {})
                    for ct_val in content.values():
                        schema = ct_val.get("schema", {})
                        props  = schema.get("properties", {})
                        params.extend(str(k) for k in props.keys())

                # Auth detection
                auth_required = bool(op.get("security", spec.get("security", [])))

                # State-changing?
                is_state = method.lower() in self._STATE_METHODS
                # GET with state-changing response schema
                responses = op.get("responses", {})
                if not is_state:
                    for code, resp_schema in responses.items():
                        if str(code) in ("201", "204"):
                            is_state = True; break

                if not is_state and method.lower() == "get":
                    continue  # Skip pure read-only GETs

                risk = 70 if method.lower() in ("delete", "put") else 50
                ep = Endpoint(
                    url       = url,
                    method    = method.upper(),
                    params    = list(dict.fromkeys(params))[:12],
                    source    = "openapi",
                    is_auth_ep= auth_required,
                    csrf_risk = risk,
                )
                eps.append(ep)
        return eps
