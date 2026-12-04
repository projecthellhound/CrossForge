"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: EvidenceChain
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

class EvidenceChain:
    """
    Complete, provable evidence record for one confirmed CSRF vulnerability.
    Designed for direct use in client reports — no interpretation required.
    """
    finding_id:        str
    endpoint_url:      str
    http_method:       str
    severity:          str
    verification_grade:str
    timeline:          List[Dict]
    victim_before:     Dict[str, Any]    # state before attack
    attacker_request:  Dict[str, Any]    # exact forged request
    victim_after:      Dict[str, Any]    # state after attack
    state_changed:     bool
    delta:             float
    token_enforced:    bool
    samesite_enforced: bool
    origin_enforced:   bool
    remediation:       str
    curl_poc:          str
