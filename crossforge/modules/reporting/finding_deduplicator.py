"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: FindingDeduplicator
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
from crossforge.core.models import FindingType, HandoffFinding, VerificationGrade

class FindingDeduplicator:
    """
    Cross-thread dedup by (method, path, technique_family).
    Best-graded variant wins; alternatives stored.
    Mirrors LDAPi's FindingDeduplicator.
    """
    _GRADE_ORDER = {
        VerificationGrade.CONFIRMED.value: 4,
        VerificationGrade.PROBABLE.value:  3,
        VerificationGrade.CANDIDATE.value: 2,
        VerificationGrade.REJECTED.value:  1,
    }
    _FAMILY = {
        FindingType.WEAK_TOKEN_VALIDATION.value:  "token_bypass",
        FindingType.MISSING_CSRF_TOKEN.value:     "token_bypass",
        FindingType.JSON_CSRF_VECTOR.value:        "content_type",
        FindingType.CONTENT_TYPE_BYPASS.value:     "content_type",
        FindingType.WEAK_ORIGIN_CHECK.value:       "origin",
        FindingType.NULL_ORIGIN_ACCEPTED.value:    "origin",
        FindingType.DEFENSE_CORRELATION.value:     "samesite",
    }

    @classmethod
    def _key(cls, f: HandoffFinding) -> str:
        p = urlparse(f.endpoint_url)
        fam = cls._FAMILY.get(f.finding_type, f.finding_type)
        return f"{f.http_method}:{p.netloc.lower()}{p.path.rstrip('/') or '/'}:{fam}"

    @classmethod
    def dedup(cls, findings: List[HandoffFinding]) -> List[HandoffFinding]:
        groups: Dict[str, List[HandoffFinding]] = defaultdict(list)
        for f in findings:
            groups[cls._key(f)].append(f)
        result: List[HandoffFinding] = []
        for _, group in groups.items():
            best = max(group, key=lambda x: (
                cls._GRADE_ORDER.get(x.verification_grade, 0),
                x.reproduction_confidence))
            best.alternative_payloads = [g.technique for g in group if g.technique != best.technique][:5]
            result.append(best)
        _SEV = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
        result.sort(key=lambda x: (-_SEV.get(x.severity, 0), -x.reproduction_confidence))
        return result
