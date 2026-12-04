"""
engines/victim/browser_manager.py

The real browser half of the Victim Engine (spec section 2B / Stage 03).

This is new code, not ported from the monolith: the monolith's
BrowserValidationEngine (now in third_party/legacy_http_forgery_engines.py)
manually injected cookie values into a Playwright context and never let the
browser decide anything for itself. VictimBrowserEngine instead either lets
the browser perform the real login navigation (`victim_login_mode: browser`)
or, as a cheaper bootstrap, seeds the browser context with the cookies a
prior HTTP-level login already won (`victim_login_mode: http`) and then lets
every subsequent cross-origin interaction be mediated by the real browser's
own SameSite/Secure/HttpOnly enforcement — the browser, not this class,
decides whether a cookie gets attached to any later request.

The Attacker Engine (engines/attacker/origin_server.py) never receives this
class, its context, or anything derived from its cookies/credentials.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from crossforge.core.logging_utils import err, ok, vprint, warn

try:
    from playwright.sync_api import (
        Browser,
        BrowserContext,
        Page,
        TimeoutError as PWTimeoutError,
        sync_playwright,
    )
    _PLAYWRIGHT_AVAILABLE = True
except ImportError:  # pragma: no cover - environment without Playwright
    _PLAYWRIGHT_AVAILABLE = False


@dataclass
class CookieMetadata:
    """Sanitized cookie attributes — spec Stage 03: 'never expose raw cookie
    values in logs'. Only shape/policy attributes are retained."""
    name: str
    domain: str
    path: str
    secure: bool
    http_only: bool
    same_site: str
    expires: float
    value_length: int

    def to_dict(self) -> Dict[str, Any]:
        d = dict(self.__dict__)
        return d


@dataclass
class VictimBrowserEngine:
    """
    Owns one isolated Playwright browser context for the duration of an
    assessment. Only this class (and session_manager.VictimContext, for the
    HTTP-bootstrap path) ever sees real cookie values or credentials.
    """
    headless: bool = True
    _playwright: Any = field(default=None, repr=False)
    _browser: Optional["Browser"] = field(default=None, repr=False)
    _context: Optional["BrowserContext"] = field(default=None, repr=False)
    _page: Optional["Page"] = field(default=None, repr=False)

    def launch(self) -> None:
        if not _PLAYWRIGHT_AVAILABLE:
            raise RuntimeError(
                "playwright is not installed; run `pip install playwright && "
                "playwright install chromium` to enable Stage 03/06 browser validation"
            )
        self._playwright = sync_playwright().start()
        self._browser = self._playwright.chromium.launch(headless=self.headless)
        # A brand-new, isolated context per assessment -- spec: "Launching
        # isolated browser contexts" / "Maintain session isolation".
        self._context = self._browser.new_context(ignore_https_errors=True)
        self._page = self._context.new_page()
        ok("Victim Engine: isolated browser context launched")

    # ------------------------------------------------------------------ #
    # Session establishment
    # ------------------------------------------------------------------ #
    def seed_from_http_session(self, requests_session, base_url: str) -> None:
        """
        Bootstrap path (`victim_login_mode: http`): copy the cookies an
        already-authenticated `requests.Session` (VictimContext) holds into
        this browser context, so the browser subsequently enforces
        SameSite/Secure/HttpOnly on them exactly as it would for a cookie it
        set itself via a real Set-Cookie response. This is the Victim
        Engine seeding its OWN browser -- the Attacker Engine never touches
        requests_session or this context.
        """
        host = urlparse(base_url).hostname or ""
        cookies: List[Dict[str, Any]] = []
        for c in requests_session.cookies:
            cookies.append({
                "name": c.name,
                "value": c.value,
                "domain": c.domain or host,
                "path": c.path or "/",
                "secure": bool(c.secure),
                "httpOnly": bool(getattr(c, "_rest", {}).get("HttpOnly", False)) if hasattr(c, "_rest") else False,
                "sameSite": (c._rest.get("SameSite", "Lax") if hasattr(c, "_rest") and c._rest else "Lax"),
            })
        if cookies:
            self._context.add_cookies(cookies)
        vprint(f"[VictimBrowserEngine] seeded {len(cookies)} cookie(s) from HTTP session into browser context")

    def login_via_browser(
        self,
        login_url: str,
        username: str,
        password: str,
        username_selector: str = "input[type=email], input[name*=user i], input[name*=email i]",
        password_selector: str = "input[type=password]",
        submit_selector: str = "button[type=submit], input[type=submit]",
        success_check: Optional[str] = None,
        timeout_ms: int = 15000,
    ) -> bool:
        """
        Real in-browser login (`victim_login_mode: browser`): navigate, fill
        the form fields a real user would fill, and submit -- the resulting
        Set-Cookie response is applied by the browser itself, not by us.
        Best-effort selector matching; pass explicit selectors for anything
        non-standard.
        """
        page = self._page
        page.goto(login_url, wait_until="domcontentloaded", timeout=timeout_ms)
        try:
            page.fill(username_selector, username, timeout=timeout_ms)
            page.fill(password_selector, password, timeout=timeout_ms)
            with page.expect_navigation(timeout=timeout_ms):
                page.click(submit_selector, timeout=timeout_ms)
        except PWTimeoutError as e:
            err(f"[VictimBrowserEngine] browser login flow timed out: {e}")
            return False

        if success_check:
            try:
                page.wait_for_selector(success_check, timeout=timeout_ms)
            except PWTimeoutError:
                warn("[VictimBrowserEngine] post-login success selector not found")
                return False
        ok("Victim Engine: in-browser login flow completed")
        return True

    # ------------------------------------------------------------------ #
    # Navigation / observation
    # ------------------------------------------------------------------ #
    def navigate(self, url: str, timeout_ms: int = 15000, wait_until: str = "load") -> None:
        self._page.goto(url, wait_until=wait_until, timeout=timeout_ms)

    def wait_for_navigation_away(self, previous_url: str, timeout_ms: int = 8000) -> bool:
        """
        Poll for the top-level frame to navigate away from `previous_url`.

        Needed because an auto-submitting PoC page (spec Stage 06 form_post
        techniques) fires its real navigation from a `setTimeout` callback
        *after* the attacker origin's own page has already reached `load` --
        so `navigate()` returning tells us nothing about whether the
        subsequent cross-origin submission has happened yet. A fixed sleep
        guessed at that timing and was unreliable under load; this polls
        `page.url` directly (with a bounded total wait) and, once it
        changes, gives the new document a brief moment to finish loading.
        Returns False for techniques that never navigate the top frame at
        all (img/fetch 'no-cors' background requests) -- that is expected,
        not an error, and callers should fall back to `wait()`.
        """
        # IMPORTANT: this polls with page.wait_for_timeout(), not
        # time.sleep(). Playwright's sync API dispatches queued
        # browser-side events (navigation, request, response -- including
        # the ones track_responses()/framenavigated rely on) only when the
        # Python side makes another Playwright call; a plain time.sleep()
        # blocks that dispatch entirely, so a real navigation that the
        # browser completed in ~150ms would sit unprocessed and
        # unobservable until something else finally called into
        # Playwright again. That was the original bug here: the fixed
        # settle-time sleep made it LOOK like the browser never navigated,
        # when it actually had -- the event just hadn't been pumped yet.
        deadline = time.time() + (timeout_ms / 1000.0)
        while time.time() < deadline:
            try:
                if self._page.url != previous_url:
                    remaining_ms = max(500, int((deadline - time.time()) * 1000))
                    try:
                        self._page.wait_for_load_state("load", timeout=remaining_ms)
                    except PWTimeoutError:
                        pass
                    return True
            except Exception:
                pass
            self._page.wait_for_timeout(100)
        return False

    def track_responses(self) -> None:
        """
        Start recording every response the page observes, same- or
        cross-origin, for the rest of this page's life (cleared on the next
        call). This is how Stage 06 confirms a cross-origin request actually
        reached the target for techniques (`<img>`, `fetch(mode:'no-cors')`)
        that fire the request in the background without ever navigating the
        top-level frame away from the attacker's PoC page -- for those,
        `current_url()` never changes, so it can't be used as evidence
        either way.
        """
        self._tracked_responses: List[Dict[str, Any]] = []

        def _on_response(resp: Any) -> None:
            try:
                self._tracked_responses.append({"url": resp.url, "status": resp.status})
            except Exception:
                pass

        self._page.on("response", _on_response)

    def tracked_responses(self) -> List[Dict[str, Any]]:
        return list(getattr(self, "_tracked_responses", []))

    def page_text(self) -> str:
        try:
            return self._page.inner_text("body")
        except Exception:
            return ""

    def page_html(self) -> str:
        return self._page.content()

    def current_url(self) -> str:
        return self._page.url

    def wait(self, seconds: float) -> None:
        """
        Pause while still letting Playwright's sync API pump its queued
        browser-side events (navigation, request, response). Deliberately
        NOT time.sleep(): that blocks the dispatch loop entirely, so an
        in-flight navigation the browser already completed wouldn't be
        observable (via current_url()/tracked_responses()) until the next
        unrelated Playwright call forced the queue to drain -- see
        wait_for_navigation_away for the full story.
        """
        self._page.wait_for_timeout(seconds * 1000)

    def screenshot(self, path: str) -> None:
        self._page.screenshot(path=path, full_page=True)

    def get_cookie_metadata(self) -> List[CookieMetadata]:
        """Stage 03 requirement: inspect cookie attributes without ever
        logging the raw value."""
        out = []
        for c in self._context.cookies():
            out.append(CookieMetadata(
                name=c.get("name", ""),
                domain=c.get("domain", ""),
                path=c.get("path", "/"),
                secure=bool(c.get("secure", False)),
                http_only=bool(c.get("httpOnly", False)),
                same_site=c.get("sameSite", "Lax"),
                expires=float(c.get("expires", -1) or -1),
                value_length=len(c.get("value", "") or ""),
            ))
        return out

    def is_authenticated(self, logged_out_markers: Optional[List[str]] = None) -> bool:
        """Heuristic session-liveness check (spec: 'Monitor session
        expiration and authentication changes')."""
        markers = logged_out_markers or ["log in", "sign in", "session expired"]
        text = self.page_text().lower()
        return not any(m in text for m in markers)

    # ------------------------------------------------------------------ #
    # Teardown
    # ------------------------------------------------------------------ #
    def close(self) -> None:
        try:
            if self._context:
                self._context.close()
            if self._browser:
                self._browser.close()
            if self._playwright:
                self._playwright.stop()
        except Exception as e:  # pragma: no cover
            warn(f"[VictimBrowserEngine] teardown warning: {e}")

    def __enter__(self) -> "VictimBrowserEngine":
        self.launch()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
