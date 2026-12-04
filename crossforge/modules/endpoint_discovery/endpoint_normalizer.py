"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: EndpointNormalizer, is_state_changing_get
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
from crossforge.core.utils import _STATE_CHANGE_METHODS
from crossforge.core.models import Endpoint
from crossforge.core.utils import classify_path_heuristics

class EndpointNormalizer:
    """Dedup + workflow labelling — mirrors LDAPi's EndpointNormalizer."""
    _WORKFLOW_PATTERNS = [r"/step\d+", r"/confirm", r"/submit", r"/finalize",
                          r"/checkout", r"/payment", r"/complete", r"/review",
                          r"/verify", r"/setup", r"/disable", r"/change",
                          r"/reset", r"/edit", r"/update", r"/delete",
                          r"/remove", r"/add", r"/create", r"/upload"]

    @staticmethod
    def normalize(eps: List[Endpoint]) -> List[Endpoint]:
        seen: Dict[str, Endpoint] = {}
        for ep in eps:
            p  = urlparse(ep.url)
            k  = f"{ep.method.upper()}:{p.netloc.lower()}{(p.path.rstrip('/') or '/')}"
            if k in seen:
                ex = seen[k]
                ex.params    = list(dict.fromkeys(ex.params + ep.params))[:10]
                ex.csrf_risk = max(ex.csrf_risk, ep.csrf_risk)
            else:
                seen[k] = ep
        return list(seen.values())

    @classmethod
    def label_workflows(cls, eps: List[Endpoint]) -> List[Endpoint]:
        groups: Dict[str, List[Endpoint]] = defaultdict(list)
        for ep in eps:
            if any(re.search(pat, urlparse(ep.url).path, re.I) for pat in cls._WORKFLOW_PATTERNS):
                parent = "/".join(urlparse(ep.url).path.rstrip("/").split("/")[:-1]) or "/"
                key    = f"{urlparse(ep.url).netloc}{parent}"
                groups[key].append(ep)
        for wf_id, group in groups.items():
            if len(group) < 2: continue
            group_sorted = sorted(group, key=lambda e: urlparse(e.url).path)
            for step, ep in enumerate(group_sorted, 1):
                ep.workflow_id   = wf_id
                ep.workflow_step = step
        return eps

    @staticmethod
    def rank(eps: List[Endpoint]) -> List[Endpoint]:
        def _score(ep: Endpoint) -> float:
            s = float(ep.csrf_risk)
            if ep.is_login_ep:  s += 25
            if ep.is_auth_ep:   s += 15
            if ep.method in _STATE_CHANGE_METHODS: s += 10
            if ep.workflow_id:  s += 5
            return s
        return sorted(eps, key=_score, reverse=True)


def is_state_changing_get(ep: Endpoint) -> bool:
    if ep.method.upper() != "GET":
        return False
    
    # 1. Classify path heuristics
    try:
        heur = classify_path_heuristics(ep.url, ep.method)
        if heur.get("is_state_change"):
            return True
    except Exception:
        pass

    # 2. Check URL action verbs
    action_verbs = {
        "delete", "update", "change", "remove", "disable", "enable", 
        "approve", "reject", "transfer", "withdraw", "deposit", "reset", "logout"
    }
    url_lower = ep.url.lower()
    try:
        path_lower = urlparse(ep.url).path.lower()
    except Exception:
        path_lower = url_lower
    path_tokens = re.split(r'[/_\-.\d]', path_lower)
    if any(verb in path_tokens for verb in action_verbs):
        return True

    # 3. Check parameters
    param_names = {
        "action", "cmd", "op", "operation", "task", "do", "exec", "perform"
    }
    if ep.params and any(p.lower() in param_names for p in ep.params):
        return True
    
    # Check if parameters include action-verbs or state change verbs
    action_param_substrings = {"action", "delete", "update", "change", "remove", "enable", "disable", "approve", "reject"}
    if ep.params and any(any(s in p.lower() for s in action_param_substrings) for p in ep.params):
        return True

    try:
        parsed_query = parse_qs(urlparse(ep.url).query)
        if any(k.lower() in param_names for k in parsed_query.keys()):
            return True
        if any(any(s in k.lower() for s in action_param_substrings) for k in parsed_query.keys()):
            return True
    except Exception:
        pass

    return False
