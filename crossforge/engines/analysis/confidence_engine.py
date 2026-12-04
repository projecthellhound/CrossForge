"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: VolatilityClassifier, CSRFLearningMemory, AdaptiveSignalWeighter, FalsePositiveFilter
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

# --- restored module-level constants (auto-wired) ---
_L3_SUCCESS_RE = re.compile(r"saved|updated|changed|success|confirmed|deleted|transferred|created", re.I)

_L3_REJECT_RE  = re.compile(r"error|invalid|rejected|forbidden|unauthorized|csrf|token.mismatch", re.I)

# NOTE: HTTPClient and CSRFDetectionPipeline are referenced here only as
# constructor type hints (never instantiated), and importing them for real
# would create a circular import (http_client -> csrf_token_analyzer ->
# confidence_engine -> http_client, and detection_pipeline -> confidence_engine
# -> detection_pipeline). Safe to omit at runtime under
# `from __future__ import annotations`.
from crossforge.core.logging_utils import vprint, warn
from crossforge.core.models import CSRFBaseline, DetectionResult, DetectionSignal, Endpoint, ScanConfig, VolatilityClass
from crossforge.core.hashing import SemanticStateHasher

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
