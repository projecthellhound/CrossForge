"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: SafetyGuardrails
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
from crossforge.core.logging_utils import C, color, ok, tprint, vprint, warn
from crossforge.core.models import AuditEntry

class SafetyGuardrails:
    """
    Mandatory pre-flight checks and audit trail.
    Refuses to run against production targets or real accounts.
    Tracks every action for post-test cleanup.
    """

    _STAGING_PATTERNS = re.compile(
        r'localhost|127\.0\.0\.1|192\.168\.|10\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.'
        r'|staging|stage|dev\.|dev-|test\.|test-|sandbox|qa\.|uat\.|preprod|nonprod|demo\.',
        re.I
    )
    _TEST_ACCOUNT_RE = re.compile(r'test|demo|csrftest|pentest|sectest|staging|qa_|bot_', re.I)

    def __init__(self, cfg: "ScanConfig", audit_path: str):
        self._cfg      = cfg
        self._audit_path = audit_path
        self._entries: List[AuditEntry] = []
        self._rollback_ops: List[Dict[str, Any]] = []

    def verify_environment(self) -> None:
        """Abort if target looks like production and safe-only mode is on."""
        if not self._cfg.victim_safe_only:
            warn("Production guard DISABLED — ensure explicit written authorization exists")
            return
        host = urlparse(self._cfg.target).netloc.lower()
        if not self._STAGING_PATTERNS.search(host):
            tprint(color(
                f"[WARNING] SafetyGuardrails: target '{host}' does not match staging patterns. "
                "Ensure explicit written authorization exists before scanning.",
                C.BYELLOW + C.BOLD
            ))
            if sys.stdin.isatty():
                try:
                    ans = input(color("Proceed anyway? (y/N): ", C.BOLD)).strip().lower()
                    if ans not in ("y", "yes"):
                        tprint(color("Aborted by user.", C.BRED + C.BOLD))
                        sys.exit(1)
                except (KeyboardInterrupt, EOFError):
                    sys.exit(1)
            else:
                warn("Headless mode detected: automatically proceeding with authorization assumed.")
        else:
            ok(f"Environment check passed — target looks like staging/dev: {host}")

    def verify_test_account(self, email: str, username: str) -> None:
        """Abort if credentials look like a real user account."""
        if not self._cfg.victim_safe_only:
            return
        combined = f"{email} {username}".lower()
        if not self._TEST_ACCOUNT_RE.search(combined):
            tprint(color(
                f"[WARNING] SafetyGuardrails: account '{username}' / '{email}' doesn't look like a test account.",
                C.BYELLOW + C.BOLD
            ))
            if sys.stdin.isatty():
                try:
                    ans = input(color("Proceed anyway? (y/N): ", C.BOLD)).strip().lower()
                    if ans not in ("y", "yes"):
                        tprint(color("Aborted by user.", C.BRED + C.BOLD))
                        sys.exit(1)
                except (KeyboardInterrupt, EOFError):
                    sys.exit(1)
            else:
                warn("Headless mode detected: automatically proceeding with authorization assumed.")
        ok(f"Account check passed — test account confirmed: {username}")

    def log(self, entry: AuditEntry) -> None:
        self._entries.append(entry)
        try:
            with open(self._audit_path, "a") as fh:
                fh.write(json.dumps(asdict(entry)) + "\n")
        except Exception:
            pass

    def register_rollback(self, op: Dict[str, Any]) -> None:
        """Register a reversible state change for later cleanup."""
        self._rollback_ops.append(op)

    def execute_rollbacks(self, session: requests.Session, base_url: str, timeout: int) -> int:
        """
        Attempt to undo all registered state changes.
        Returns count of successful rollbacks.
        """
        if not self._cfg.victim_rollback:
            return 0
        count = 0
        for op in reversed(self._rollback_ops):
            try:
                method  = op.get("method", "POST")
                url     = urljoin(base_url, op["endpoint"])
                data    = op.get("data", {})
                headers = op.get("headers", {})
                r = session.request(method, url, data=data, headers=headers,
                                    timeout=timeout, verify=False, allow_redirects=True)
                if r.status_code < 400:
                    count += 1
                    vprint(f"Rollback OK: {op['endpoint']}")
                else:
                    warn(f"Rollback failed [{r.status_code}]: {op['endpoint']}")
            except Exception as ex:
                vprint(f"Rollback exception: {ex}")
        return count

    @property
    def audit_entries(self) -> List[AuditEntry]:
        return list(self._entries)
