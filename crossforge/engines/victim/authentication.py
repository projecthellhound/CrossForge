"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: SecureCredentialProvider, MFAProvider, TOTPMFAProvider, ManualMFAProvider, _build_mfa_provider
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
from crossforge.core.logging_utils import C, color, err, info, tprint, vprint, warn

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
