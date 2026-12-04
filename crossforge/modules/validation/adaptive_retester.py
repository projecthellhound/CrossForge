"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: AdaptiveRetester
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
from crossforge.core.models import VictimBypassResult

class AdaptiveRetester:
    """
    Intelligent bypass retester that tracks attempts and schedules
    remaining untried vector families.
    """
    def __init__(self, max_iterations: int = 10):
        self.max_iterations = max_iterations
        self._history: List[VictimBypassResult] = []
        self._vectors_tried: Set[str] = set()

    @property
    def history(self) -> List[VictimBypassResult]:
        return self._history

    @property
    def successes(self) -> List[VictimBypassResult]:
        return [r for r in self._history if r.confirmed]

    @property
    def found_exploit(self) -> bool:
        return any(r.confirmed for r in self._history)

    def record(self, result: VictimBypassResult) -> None:
        if result:
            self._history.append(result)
            self._vectors_tried.add(result.vector)

    def record_many(self, results: List[VictimBypassResult]) -> None:
        for r in results:
            self.record(r)

    def next_vectors(self) -> List[str]:
        all_vecs = [
            "token_omission",
            "token_empty",
            "token_mutation",
            "token_reuse_stale",
            "token_cross_endpoint",
            "json_content_type",
            "charset_bypass",
            "multipart_bypass",
            "null_origin",
            "spoofed_origin",
            "header_case",
            "method_override",
        ]
        tried = set()
        for v in self._vectors_tried:
            for family in all_vecs:
                if v.startswith(family):
                    tried.add(family)
        return [v for v in all_vecs if v not in tried]
