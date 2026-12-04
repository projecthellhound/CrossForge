"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: ExecutiveReportGeneratorV2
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
from crossforge.core.models import FrameworkProfile, TokenRotationPolicy, TokenScope
from crossforge.core.utils import now_iso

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
