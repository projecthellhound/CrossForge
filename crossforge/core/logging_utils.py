"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: C, color, tprint, vprint, ok, warn, err, info, found, phase_header, phase_summary_box, section, print_finding_card, StatusBoard
"""
from __future__ import annotations

#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║  CSRFAgent v2.0  —  AUTONOMOUS ADAPTIVE CSRF DETECTION ENGINE               ║
║  Enterprise-Grade | Bug-Bounty Ready | Handoff-Ready JSON Output            ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  Architecture ported from: LDAPi Detection Agent v15 + HELLHOUND CMDinj    ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  [+] ControlPlaneIntelligence    [+] Tiered Technique System (T0→T4)        ║
║  [+] ThreeStepVerifier           [+] 6-Layer FalsePositiveFilter            ║
║  [+] DetectionPipeline (8 det.)  [+] EMA LearningMemory (path-scoped)      ║
║  [+] VolatilityClassifier        [+] AdaptiveBudgetManager (Mode A/B/C)    ║
║  [+] CSRFProtectionModelDetector [+] TargetProfilerEngine                   ║
║  [+] CrossEndpointCorrelator     [+] MultiStepWorkflowAnalyzer             ║
║  [+] ActionConfirmator           [+] NetworkJitterCalibrator                ║
║  [+] AdaptiveRateController      [+] AdaptiveBaselineCircuitBreaker         ║
║  [+] NDJSON Audit Trail          [+] SARIF + JSON Handoff Output            ║
║  [+] CMDinj ExternalEndpointLoader (bare/object/OpenAPI/label formats)      ║
║  Detection Only — No exploit generation, No destructive actions             ║
╚══════════════════════════════════════════════════════════════════════════════╝

Workflow:
  Phase 0 — Pre-flight (Liveness + Framework + Protection Model + Jitter Cal.)
  Phase 1 — Discovery  (Crawl + Forms + API Specs + External Loader)
  Phase 2 — Baseline   (Volatility Classification + Target Profiling)
  Phase 3 — Detection  (Tiered Technique Engine + 8-Detector Pipeline)
  Phase 4 — Verification (Three-Step Proof + 6-Layer FP Filter + Action Confirm)
  Phase 5 — Analysis   (Cross-Endpoint Correlation + Workflow Gap Analysis)
  Phase 6 — Reporting  (JSON Handoff + NDJSON Audit + CLI Summary)

!! Authorised security testing only !!
"""


# ═══════════════════════════════════════════════════════════════════════════════
# §1  STDLIB IMPORTS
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

# ═══════════════════════════════════════════════════════════════════════════════
# §2  VERSION & BANNER
# ═══════════════════════════════════════════════════════════════════════════════
VERSION    = "4.0"
TOOL_NAME  = "CrossForge"
BUILD_DATE = "2026-05-16"

BANNER = r"""
 _________                           ___________             ____         
\_   ___ \______  ____  ______ _____\_   _____/__________  / ___\  ____  
/    \  \|_  __ \/  _ \/  ___//  ___/|    __)/  _ \_  __ \/ /_/  >/ __ \ 
\     \___|  | \(  <_> )___ \ \___ \ |     \(  <_> )  | \/\___  /\  ___/ 
 \______  /__|   \____/____  >____  >\___  / \____/|__|  /_____/  \___  >
        \/                 \/     \/     \/                           \/ 

"""

# ═══════════════════════════════════════════════════════════════════════════════
# §3  CONSOLE LAYER
# ═══════════════════════════════════════════════════════════════════════════════
_VERBOSE = False
_QUIET   = False
_lock    = threading.Lock()




class C:
    RESET   = "\033[0m";  BOLD    = "\033[1m";  DIM     = "\033[2m"
    RED     = "\033[31m"; GREEN   = "\033[32m"; YELLOW  = "\033[33m"
    BLUE    = "\033[34m"; MAGENTA = "\033[35m"; CYAN    = "\033[36m"
    BRED    = "\033[91m"; BGREEN  = "\033[92m"; BYELLOW = "\033[93m"
    BBLUE   = "\033[94m"; BMAGENTA= "\033[95m"; BCYAN   = "\033[96m"
    BWHITE  = "\033[97m"


def color(text, *styles):
    return "".join(styles) + str(text) + C.RESET


def tprint(*a, **kw):
    with _lock:
        try:
            print(*a, **kw)
        except UnicodeEncodeError:
            import sys
            sep = kw.get('sep', ' ')
            end = kw.get('end', '\n')
            file = kw.get('file', sys.stdout)
            text = sep.join(str(x) for x in a) + end
            try:
                enc = getattr(file, 'encoding', 'utf-8') or 'utf-8'
                file.buffer.write(text.encode(enc, errors='replace'))
                file.flush()
            except Exception:
                clean = "".join(c if ord(c) < 128 else "?" for c in text)
                file.write(clean)


def vprint(msg):
    if _VERBOSE:
        tprint(f"  {color('[v]', C.DIM)} {color(msg, C.DIM)}")


def set_verbose(verbose: bool = False, quiet: bool = False) -> None:
    """CLI entry point (main.py) calls this once at startup instead of
    poking the module globals directly."""
    global _VERBOSE, _QUIET
    _VERBOSE = bool(verbose)
    _QUIET = bool(quiet)


def ok(t):      tprint(color("[+] ", C.BGREEN  + C.BOLD) + t)


def warn(t):    tprint(color("[!] ", C.BYELLOW + C.BOLD) + t)


def err(t):     tprint(color("[-] ", C.BRED    + C.BOLD) + t)


def info(t):    tprint(color("[*] ", C.BCYAN   + C.BOLD) + t)


def found(t):   tprint(color("[FOUND] ", C.BRED + C.BOLD) + t)


def phase_header(number: int, name: str) -> None:
    W   = 78
    col = _PHASE_COLORS.get(number, C.BCYAN)
    ico = _PHASE_ICONS.get(number, "▶")
    inner = f"  {ico}  PHASE {number} — {name.upper()}  {ico}  "
    pad = max(0, W - 2 - len(inner))
    lp, rp = pad // 2, pad - pad // 2
    tprint(f"\n{col}╔{'═'*(W-2)}╗{C.RESET}")
    tprint(f"{col}║{' '*lp}{C.BOLD}{inner}{C.RESET}{col}{' '*rp}║{C.RESET}")
    tprint(f"{col}╚{'═'*(W-2)}╝{C.RESET}")


def phase_summary_box(title: str, rows: list, col: str = C.CYAN, width: int = 70) -> None:
    tprint(f"\n{col}┌{'─'*(width-2)}┐{C.RESET}")
    tprint(f"{col}│{C.RESET} {C.BOLD}{title.center(width-4)}{C.RESET} {col}│{C.RESET}")
    tprint(f"{col}├{'─'*(width-2)}┤{C.RESET}")
    for k, v in rows:
        line = f" {str(k).ljust(28)} │ {str(v)}"
        raw  = re.sub(r'\x1b\[[0-9;]*m', '', line)
        pad  = max(0, width - 3 - len(raw))
        tprint(f"{col}│{C.RESET}{line}{' '*pad} {col}│{C.RESET}")
    tprint(f"{col}└{'─'*(width-2)}┘{C.RESET}")


def section(title: str) -> None:
    bar = color("─" * 72, C.DIM + C.CYAN)
    tprint(f"\n{bar}\n  {color(title, C.BOLD + C.BCYAN)}\n{bar}")


def print_finding_card(f: "HandoffFinding", idx: int = 0) -> None:
    sev_col = {
        "CRITICAL": C.BRED, "HIGH": C.BYELLOW,
        "MEDIUM": C.BCYAN,  "LOW": C.DIM,
    }.get(f.severity, C.BCYAN)
    num = color(f"#{idx}", C.BRED + C.BOLD) if idx else ""
    tprint(f"\n  {num}  {color(f.http_method, C.BYELLOW)}  {color(f.endpoint_url, C.BWHITE)}")
    tprint(f"  {color('  param     :', C.DIM)} {color(f.parameter_name, sev_col, C.BOLD)}  "
           f"{color(f.severity, sev_col, C.BOLD)}")
    tprint(f"  {color('  finding   :', C.DIM)} {color(f.finding_type, C.BMAGENTA)}")
    tprint(f"  {color('  grade     :', C.DIM)} {color(f.verification_grade, C.BCYAN)}")
    tprint(f"  {color('  confidence:', C.DIM)} "
           f"{color(str(f.reproduction_confidence)+'%', C.BGREEN if f.reproduction_confidence >= 70 else C.BYELLOW)}")
    tprint(f"  {color('  technique :', C.DIM)} {color(f.technique, C.DIM)}")
    if f.evidence.get("error_snippet"):
        tprint(f"  {color('  evidence  :', C.DIM)} {color(f.evidence['error_snippet'][:100], C.BGREEN)}")
    tprint(f"  {color('  curl      :', C.DIM)} {color(f.curl_poc[:140], C.BYELLOW)}")


# --- restored module-level constants (auto-wired) ---
_PHASE_COLORS = {
    0: C.BBLUE, 1: C.BCYAN, 2: C.BMAGENTA,
    3: C.BYELLOW, 4: C.BRED, 5: C.BYELLOW, 6: C.BGREEN,
}

_PHASE_ICONS = {0: "⚙", 1: "🕸", 2: "📐", 3: "💉", 4: "✅", 5: "🔗", 6: "📊"}


class StatusBoard:
    def __init__(self, active: bool = True):
        self.active  = active
        self.phase   = "Init"
        self.target  = ""
        self.reqs    = 0
        self.vulns   = 0
        self._run    = False
        self._t: Optional[threading.Thread] = None

    def start(self):
        if not self.active or _VERBOSE:
            return
        self._run = True
        self._t   = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def stop(self):
        self._run = False
        if self._t:
            self._t.join(1.0)
            sys.stderr.write("\r\033[2K")

    def _loop(self):
        t0 = time.time()
        while self._run:
            el  = int(time.time() - t0)
            m, s = divmod(el, 60)
            ln = (f"{color(f'{m:02d}:{s:02d}', C.DIM)} "
                  f"{color('ph:', C.BCYAN)}{color(self.phase[:10], C.BWHITE):<10} "
                  f"{color('req:', C.BCYAN)}{color(str(self.reqs), C.BWHITE):<5} "
                  f"{color('vuln:', C.BCYAN)}{color(str(self.vulns), C.BRED if self.vulns else C.BGREEN):<3}")
            sys.stderr.write(f"\r\033[2K{ln}")
            sys.stderr.flush()
            time.sleep(0.4)
