"""
Auto-extracted from the CrossForge.py monolith (migration pass).
Contains: AdaptiveBudgetManager, AdaptiveRateController, HTTPClient, TargetLivenessChecker, NetworkJitterCalibrator, AdaptiveBudgetManagerV2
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
from crossforge.core.logging_utils import err, info, ok, vprint, warn
from crossforge.core.models import BudgetMode, ScanConfig
from crossforge.engines.analysis.csrf_token_analyzer import CSRFTokenManager


# --- restored module-level constants (auto-wired) ---
_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0",
]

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
            # bug fix (migration pass): post()/request() can also set
            # allow_redirects via **kwargs, which collided with the
            # hardcoded keyword argument below and raised
            # "got multiple values for keyword argument 'allow_redirects'"
            # on every POST. setdefault lets an explicit caller value win.
            kwargs.setdefault("allow_redirects", True)
            resp = s.request(method, url, timeout=self._cfg.timeout, **kwargs)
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
