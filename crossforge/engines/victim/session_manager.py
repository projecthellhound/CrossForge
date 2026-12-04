"""
engines/victim/session_manager.py

Real authenticated-victim session management (spec Stage 03). Relocated out
of core/models.py during the modularization pass: this class performs live
HTTP authentication, MFA handling, and CSRF-token retrieval, so it belongs in
the Victim Engine layer, not among the plain data models.
"""

# --- cross-module imports (auto-wired) ---
from crossforge.engines.analysis.csrf_token_analyzer import _TOKEN_FIELD_NAMES
from crossforge.core.utils import _AUTH_SUCCESS_RE
from crossforge.core.models import VictimProfile, TokenAnalysis
from crossforge.engines.victim.authentication import MFAProvider
from crossforge.engines.analysis.csrf_token_analyzer import _extract_tokens
from crossforge.core.logging_utils import info, err, ok

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from urllib.parse import urljoin
from typing import Any, Dict, List, Optional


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

    def _extract_login_token(self, html: str) -> TokenAnalysis:
        """Pull CSRF token from login form for token-protected login flows.
        Returns the full TokenAnalysis (not just the value) so the caller
        can post it under its actually-discovered field name -- discarding
        field_name here used to force a guess-every-common-name fallback
        even when the real name was already known."""
        return _extract_tokens(type("_R", (), {"text": html, "headers": {}, "cookies": {}})())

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

        token_analysis = self._extract_login_token(login_page.text)
        csrf_token = token_analysis.value or ""

        # Step 2: POST credentials
        post_data: Dict[str, str] = {
            "username":   self._cfg.victim_username,
            "email":      self._cfg.victim_username,   # some apps use email field
            "login":      self._cfg.victim_username,
            "password":   self._cfg.victim_password,
            "passwd":     self._cfg.victim_password,
        }
        if csrf_token:
            # Post under the field name the word-boundary analyzer actually
            # found first (field_name) -- the real name the form expects,
            # when we have it -- then also spray the common fallback names
            # (_TOKEN_FIELD_NAMES) in case the form uses a non-standard
            # delivery (e.g. the token field is split across a differently-
            # cased or prefixed name than what _extract_tokens reported).
            if token_analysis.field_name:
                post_data[token_analysis.field_name] = csrf_token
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
