"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: classify_path_heuristics, _body_hash, _norm_body_hash, _tokenize_4gram, sim_delta, _random_token, _matches_any, now_iso, finding_id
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

# --- restored module-level constants (auto-wired) ---
_DYNAMIC_TOKEN_RE = re.compile(
    r"(?:csrf|nonce|token|_token|requestId)\s*[:=]\s*[\"']?[a-zA-Z0-9+/=_\-]{8,}[\"']?|"
    r"\b\d{10,13}\b|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}",
    re.I,
)

_AUTH_SUCCESS_RE = re.compile(
    r"\b(logout|sign.out|dashboard|admin.panel|authenticated|welcome|"
    r"my.account|profile|access.granted|session.active)\b", re.I,
)

_AUTH_FAIL_RE = re.compile(
    r"invalid.credentials?|authentication.fail|login.fail|incorrect.password|"
    r"access.denied|unauthori[sz]ed|bad.credentials?", re.I,
)

_STATE_CHANGE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def classify_path_heuristics(url: str, method: str) -> Dict[str, Any]:
    """
    Scores paths dynamically based on HTTP method, path segments, and semantic keywords.
    Avoids hardcoding rigid patterns, returning classification scores.
    """
    try:
        path = urlparse(url).path.lower()
    except Exception:
        path = url.lower()
    score = 0
    method = method.upper()

    # Base method scoring
    if method in _STATE_CHANGE_METHODS:
        score += 35

    # Critical path state-changing keywords
    state_keywords = {"update", "change", "delete", "transfer", "settings", "admin", "password", "remove", "approve", "reject", "enable", "disable", "create", "add", "save", "edit", "modify", "reset", "withdraw", "deposit"}
    path_tokens = re.split(r'[/_\-.\d]', path)
    matched_state = [t for t in path_tokens if t in state_keywords]
    score += len(matched_state) * 15

    # Workflow keywords
    workflow_keywords = {"step", "confirm", "submit", "finalize", "checkout", "complete", "payment", "pay", "order", "verify", "next"}
    matched_workflow = [t for t in path_tokens if t in workflow_keywords]
    score += len(matched_workflow) * 10

    # Auth and login keywords
    auth_keywords = {"login", "signin", "sign-in", "auth", "sso", "session", "bind", "token", "register", "signup"}
    matched_auth = [t for t in path_tokens if t in auth_keywords]
    
    is_auth = len(matched_auth) > 0
    is_login = any(t in path_tokens for t in {"login", "signin", "sign-in"})

    return {
        "score": score,
        "is_state_change": (score >= 25) or (method == "GET" and len(matched_state) > 0),
        "is_auth": is_auth,
        "is_login": is_login,
        "is_workflow": len(matched_workflow) > 0
    }


def _body_hash(text: str) -> str:
    return hashlib.md5(text.encode("utf-8", errors="replace")).hexdigest()


def _norm_body_hash(text: str) -> str:
    n = _DYNAMIC_TOKEN_RE.sub("__DYN__", text)
    n = re.sub(r'\d+', '__N__', n)
    n = re.sub(r'\s+', ' ', n).strip()
    return hashlib.md5(n.encode("utf-8", errors="replace")).hexdigest()


def _tokenize_4gram(text: str) -> Set[str]:
    cleaned = re.sub(r'\s+', ' ', _DYNAMIC_TOKEN_RE.sub("__D__", text)).strip().lower()[:4000]
    if len(cleaned) <= 4:
        return set(cleaned)
    return {cleaned[i:i+4] for i in range(len(cleaned) - 3)}


def sim_delta(a: str, b: str) -> float:
    if not a and not b: return 0.0
    if not a or not b:  return 1.0
    sa, sb = _tokenize_4gram(a), _tokenize_4gram(b)
    if not sa and not sb: return 0.0
    return 1.0 - (len(sa & sb) / len(sa | sb))


def _random_token(length: int = 32) -> str:
    return secrets.token_hex(length)


def _matches_any(url: str, patterns) -> bool:
    path = urlparse(url).path.lower()
    if isinstance(patterns, re.Pattern):
        return bool(patterns.search(path))
    return any(re.search(p, path) for p in patterns)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def finding_id() -> str:
    return f"CSRF-{uuid.uuid4().hex[:8].upper()}"
