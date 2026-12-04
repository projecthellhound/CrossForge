"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: ScanSessionLogger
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
from crossforge.core.logging_utils import err
from crossforge.core.models import HandoffFinding, ScanConfig, ScanHandoff
from crossforge.core.utils import now_iso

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
