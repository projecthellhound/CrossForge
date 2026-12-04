"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: HandoffSerializer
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
from crossforge.core.models import HandoffFinding, ScanConfig, ScanHandoff
from crossforge.core.utils import now_iso
from crossforge.core.logging_utils import TOOL_NAME, VERSION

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
