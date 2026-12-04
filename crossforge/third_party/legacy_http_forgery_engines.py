"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: BrowserValidationEngine, VictimSessionManager, ThreeSessionOrchestrator, DualRoleEngine, ScanOrchestrator, VictimBypassEngine, VictimCentricOrchestrator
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
from crossforge.core.assessment_context import AdaptiveScanController, ControlPlaneIntelligence
from crossforge.core.authorization_guard import SafetyGuardrails
from crossforge.core.event_manager import ScanSessionLogger
from crossforge.core.http_client import AdaptiveBudgetManager, AdaptiveBudgetManagerV2, HTTPClient, NetworkJitterCalibrator, TargetLivenessChecker
from crossforge.core.logging_utils import C, StatusBoard, TOOL_NAME, VERSION, color, err, found, info, ok, phase_header, phase_summary_box, print_finding_card, section, tprint, vprint, warn

# This module is preserved for reference only (see MIGRATION_NOTES.md: the
# spec-mandated Victim/Attacker Engine split replaced its server-side
# cookie-forging trust model) and is never imported by the live pipeline,
# so _VERBOSE is a local, static stand-in rather than a live import of
# logging_utils' mutable toggle -- it won't track `set_verbose()`.
_VERBOSE = False
from crossforge.core.models import AuditEntry, BudgetMode, CSRFBaseline, Endpoint, FindingType, FrameworkProfile, HandoffFinding, ProtectionModel, ScanConfig, ScanHandoff, Severity, StateSnapshot, TokenDepthResult, TokenRotationPolicy, TokenScope, VerificationGrade, VictimBypassResult, VictimCentricFinding
from crossforge.engines.victim.session_manager import VictimContext
from crossforge.core.utils import _body_hash, _random_token, classify_path_heuristics, finding_id, now_iso, sim_delta
from crossforge.engines.analysis.confidence_engine import CSRFLearningMemory, FalsePositiveFilter
from crossforge.engines.analysis.cookie_policy_analyzer import _analyse_cookies
from crossforge.engines.analysis.csrf_token_analyzer import CSRFBaselineCollector, TokenRotationAnalyzer, TokenScopeAnalyzer, _extract_tokens
from crossforge.engines.analysis.origin_validator import CSRFProtectionModelDetector
from crossforge.core.hashing import SemanticStateHasher
from crossforge.engines.analysis.vulnerability_classifier import _cvss, _remediation, _vc_remediation
from crossforge.engines.attacker.cross_origin_simulator import SameSiteLaxBypassExecutor
from crossforge.engines.attacker.scenario_generator import build_curl_poc
from crossforge.engines.victim.authentication import SecureCredentialProvider, _build_mfa_provider
from crossforge.modules.csrf_detection.cause_detector import CSRFCauseDetector
from crossforge.modules.csrf_detection.content_type_bypass import ContentTypeBypassDetector
from crossforge.modules.csrf_detection.detection_pipeline import CSRFDetectionPipeline
from crossforge.modules.csrf_detection.samesite_bypass import SameSiteBypassAnalyzer
from crossforge.modules.endpoint_discovery.endpoint_normalizer import EndpointNormalizer, is_state_changing_get
from crossforge.modules.endpoint_discovery.external_loader import ExternalEndpointLoader
from crossforge.modules.reconnaissance.framework_detector import FrameworkDetectionEngineV2
from crossforge.modules.reconnaissance.js_miner import JSMiningIntegrator
from crossforge.modules.reconnaissance.openapi_parser import OpenAPISpecParser
from crossforge.modules.reconnaissance.spa_discovery import SPADiscoveryEngine
from crossforge.modules.reconnaissance.hellhound_adapter import HellhoundSpiderAdapter, HellhoundSpiderUnavailable
from crossforge.modules.reconnaissance.target_profiler import CSRFTargetProfiler
from crossforge.modules.reconnaissance.workflow_mapper import BaselineWorkflowMapper
from crossforge.modules.reporting.executive_report import ExecutiveReportGeneratorV2
from crossforge.modules.reporting.finding_deduplicator import FindingDeduplicator
from crossforge.modules.reporting.handoff_serializer import HandoffSerializer
from crossforge.modules.reporting.report_builder import ClientReportBuilder
from crossforge.modules.validation.action_confirmator import ActionConfirmator
from crossforge.modules.validation.adaptive_retester import AdaptiveRetester
from crossforge.modules.validation.forensic_verdict_engine import ForensicStateVerifier, ForensicVerdictEngine
from crossforge.modules.validation.three_step_verifier import ThreeStepVerifier
from crossforge.modules.validation.token_enforcement_validator import TokenEnforcementValidator
from crossforge.modules.validation.token_validation_depth import TokenValidationDepthTester
from crossforge.modules.validation.workflow_analyzer import CrossEndpointCorrelator, MultiStepWorkflowAnalyzer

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
            try:
                eps = HellhoundSpiderAdapter(self._cfg).discover(self._cfg.target)
            except HellhoundSpiderUnavailable:
                eps = []
            html = ""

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
