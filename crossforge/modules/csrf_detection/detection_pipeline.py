"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: CSRFDetectionPipeline, _enhanced_pipeline_run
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
from crossforge.core.logging_utils import vprint
from crossforge.core.models import CSRFBaseline, DetectionResult, DetectionSignal, Endpoint, FindingType, ScanConfig, Severity
from crossforge.core.utils import sim_delta
from crossforge.engines.analysis.confidence_engine import AdaptiveSignalWeighter
from crossforge.engines.analysis.cookie_policy_analyzer import _classify_response
from crossforge.core.hashing import SemanticStateHasher
from crossforge.modules.csrf_detection.cause_detector import CSRFCauseDetector


# --- restored module-level constants (auto-wired) ---
_D5_SUCCESS_RE = re.compile(
    r"saved|updated|changed|confirmed|success|completed|deleted|"
    r"password changed|email updated|settings saved|transfer complete", re.I)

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

    def run_v2(
        self,
        resp: requests.Response,
        baseline: "CSRFBaseline",
        technique: str = "",
        framework: str = "generic",
    ) -> DetectionResult:
        """v2.0: Enhanced pipeline run with adaptive signal weighting.

        Re-aggregates the base `run()` signal set through the
        AdaptiveSignalWeighter so scoring reflects endpoint volatility and
        framework-specific technique reliability, instead of the static
        per-detector weights used by `run()` alone.
        """
        result = self.run(resp, baseline, technique)
        if result.signals:
            new_score, explanation = AdaptiveSignalWeighter.aggregate(
                result.signals,
                volatility=baseline.volatility.value if baseline.volatility else "STATIC",
                framework=framework,
                technique=technique,
            )
            result.score = new_score
            vprint(f"[PipelineV2] {explanation}")
        return result
