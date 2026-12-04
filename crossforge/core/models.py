"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: Severity, FindingType, VerificationGrade, VolatilityClass, ProtectionModel, TechniqueTier, BudgetMode, ScanConfig, Endpoint, TokenAnalysis, CookieAnalysis, CSRFBaseline, Technique, DetectionSignal, DetectionResult, HandoffFinding, ScanHandoff, TokenRotationPolicy, TokenScope, MinedEndpoint, FrameworkProfile, TokenDepthResult, ForensicVerdict, AuditEntry, VictimProfile, VictimContext, StateSnapshot, ExploitEvidence, VictimBypassResult, CriticalWorkflow, VictimCentricFinding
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
from crossforge.core.utils import now_iso
from crossforge.core.hashing import SemanticStateHasher
from crossforge.core.logging_utils import TOOL_NAME, VERSION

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


class BrowserValidationVerdict(str, Enum):
    """
    Stage 06 outcome classes (spec section 3, Stage 06) -- distinct from
    VerificationGrade, which grades the HTTP-level (Stage 4) detection
    signals. This enum only applies to the real browser-mediated
    confirmation pass in modules/validation/cross_origin_validator.py.
    """
    CONFIRMED    = "CONFIRMED"      # a controlled cross-origin request demonstrably caused an unauthorized state change
    POTENTIAL    = "POTENTIAL"      # insufficient security controls identified, but exploitability not established
    PROTECTED    = "PROTECTED"      # the tested attack scenario was successfully prevented
    INCONCLUSIVE = "INCONCLUSIVE"   # environmental restrictions or insufficient evidence prevented reliable validation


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

    # Stage 02 discovery is fronted by the external hellhound-spider
    # package (pip: hellhound-spider, CLI: `spider`) -- see
    # modules/reconnaissance/hellhound_adapter.py. These control how it's
    # invoked; they do not affect CrossForge's own ScopeGuard filtering,
    # which still runs on whatever endpoints come back.
    spider_binary:       str            = "spider"
    spider_no_playwright: bool          = False
    spider_max_runtime:  int            = 0     # 0 = adapter derives a cap from cfg.timeout
    spider_extra_args:   List[str]      = field(default_factory=list)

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
            # Deferred import: csrf_token_analyzer imports ScanConfig from
            # this module, so a top-level import here would be circular.
            # (Pre-existing bug fixed in the same pass: _TOKEN_FIELD_NAMES
            # was referenced below with no import at all -- this branch is
            # only reachable when an operator sets token_field_names, which
            # defaults to empty, so it had never actually been exercised.)
            from crossforge.engines.analysis.csrf_token_analyzer import (
                _TOKEN_FIELD_NAMES, register_custom_token_names,
            )
            for name in self.token_field_names:
                if name.strip():
                    _TOKEN_FIELD_NAMES.add(name.strip().lower())
            # Also register with the word-boundary analyzer (XSRFProbe-style
            # matching) so an operator-supplied field name gets the same
            # high-confidence, name-match-is-sufficient treatment as the
            # built-in framework names, not just a plain membership check.
            register_custom_token_names(self.token_field_names)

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

    # ── Stage 03/05 browser-mediated engine fields (modularization pass) ────
    browser_validation:  bool            = True   # Use the real browser-mediated Victim/Attacker engines for Stage 6 confirmation
    browser_headless:    bool            = True   # Run the victim browser headless
    victim_login_mode:   str             = "http" # "http" (VictimContext session, cookies seeded into the browser) | "browser" (Playwright fills and submits the real login form)
    attacker_bind_host:  str             = "127.0.0.1"  # Interface the isolated attacker-origin server binds to
    attacker_bind_port:  int             = 0      # 0 = OS-assigned ephemeral port
    max_browser_confirmations: int       = 15     # Cap on how many candidate findings get the (slow) browser-mediated confirmation pass
    assume_yes:           bool            = False  # Skip the Stage 05/06 interactive human-approval gate (scope.yaml: require_human_approval) -- for pre-authorized/non-interactive engagements only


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


@dataclass
class FrameworkProfile:
    detected:          str   = "generic"
    confidence:        float = 0.0
    version_hint:      str   = ""
    known_vulns:       List[str] = field(default_factory=list)
    protection_defaults: Dict   = field(default_factory=dict)
    bypass_hints:      List[str] = field(default_factory=list)


@dataclass
class TokenDepthResult:
    endpoint_url:       str
    strength_score:     float           # 0.0 (broken) – 1.0 (solid)
    tests:              Dict[str, Dict]  # test_name → {passed, evidence, severity}
    critical_failures:  List[str]        # tests that are mandatory and failed
    vulnerabilities:    List[str]
    overall_verdict:    str              # STRONG | MODERATE | WEAK | BROKEN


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


@dataclass
class VictimProfile:
    user_id:    str                = ""
    username:   str                = ""
    email:      str                = ""
    privileges: List[str]          = field(default_factory=list)
    is_admin:   bool               = False
    raw:        Dict[str, Any]     = field(default_factory=dict)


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
