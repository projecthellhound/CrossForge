"""
modules/validation/cross_origin_validator.py

Stage 06 controlled validation (spec section 3) -- the authoritative,
browser-mediated confirmation pass. New code: this replaces the monolith's
server-side cookie-forging validators (see
third_party/legacy_http_forgery_engines.py) with the architecture the spec
actually requires -- a real Victim browser navigating to a real,
isolated Attacker origin, so the browser itself decides whether the
victim's cookie gets attached.

This module only EVER emits CONFIRMED / PROTECTED / INCONCLUSIVE.
POTENTIAL (spec: "insufficient controls identified, but exploitability not
established") is assigned upstream, by the orchestrator, to Stage-4
candidates that never reach this validator at all (browser_validation
disabled, or max_browser_confirmations budget exhausted) -- it is not a
verdict this validator produces for a run it actually completed.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from crossforge.core.logging_utils import ok, vprint, warn
from crossforge.core.models import BrowserValidationVerdict, Endpoint, StateSnapshot, Technique
from crossforge.engines.attacker.origin_server import AttackerOriginServer, build_html_poc
from crossforge.engines.victim.browser_manager import VictimBrowserEngine
from crossforge.engines.victim.session_manager import VictimContext


@dataclass
class BrowserValidationResult:
    endpoint: str
    technique: str
    verdict: BrowserValidationVerdict
    reason: str
    baseline_hash: str
    post_attack_hash: str
    poc_url: str
    screenshot_path: Optional[str] = None
    control_noise_detected: bool = False


@dataclass
class CrossOriginValidator:
    """
    Drives one (endpoint, technique) confirmation attempt end-to-end:
    baseline -> natural-noise control -> cross-origin attack via the real
    attacker origin -> post-attack state -> verdict.
    """
    victim_ctx: VictimContext
    browser: VictimBrowserEngine
    attacker: AttackerOriginServer
    state_check_path: str
    settle_seconds: float = 1.5
    control_gap_seconds: float = 0.5
    screenshot_dir: Optional[str] = None

    def validate(
        self,
        ep: Endpoint,
        technique: Technique,
        payload_data: Dict[str, str],
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> BrowserValidationResult:
        poc_id = uuid.uuid4().hex[:8]

        # 1. Natural-volatility control: capture state twice, untouched, to
        #    make sure the endpoint doesn't just change on its own (spec:
        #    "Establish legitimate baseline behavior").
        pre_control = StateSnapshot.capture(self.victim_ctx, self.state_check_path)
        time.sleep(self.control_gap_seconds)
        baseline = StateSnapshot.capture(self.victim_ctx, self.state_check_path)

        if pre_control.semantic_hash != baseline.semantic_hash:
            return BrowserValidationResult(
                endpoint=ep.url, technique=technique.name,
                verdict=BrowserValidationVerdict.INCONCLUSIVE,
                reason="endpoint state changes with no action taken; baseline diffing is unreliable here",
                baseline_hash=baseline.semantic_hash, post_attack_hash="",
                poc_url="", control_noise_detected=True,
            )

        # 2. Build and serve the real cross-origin PoC on the isolated
        #    attacker origin, then let the VICTIM BROWSER navigate to it.
        poc_html = build_html_poc(ep, technique.name, payload_data, extra_headers)
        poc_url = self.attacker.add_page(f"/poc/{poc_id}", poc_html)

        self.browser.track_responses()
        try:
            self.browser.navigate(poc_url)
        except Exception as e:
            warn(f"[CrossOriginValidator] navigation to PoC page failed: {e}")
            return BrowserValidationResult(
                endpoint=ep.url, technique=technique.name,
                verdict=BrowserValidationVerdict.INCONCLUSIVE,
                reason=f"browser could not load the attacker PoC page: {e}",
                baseline_hash=baseline.semantic_hash, post_attack_hash="",
                poc_url=poc_url,
            )

        # Auto-submitting techniques (form_post*) navigate the top frame
        # away from the PoC page on their own schedule (a setTimeout after
        # the PoC page's own `load`), so wait for that to actually happen
        # instead of guessing a fixed delay. Techniques that never navigate
        # the top frame (img/fetch 'no-cors') correctly report no change
        # here -- that's expected, so fall back to the configured settle
        # window for their background request to land.
        navigated = self.browser.wait_for_navigation_away(
            poc_url, timeout_ms=int(self.settle_seconds * 1000) + 5000
        )
        if not navigated:
            self.browser.wait(self.settle_seconds)

        shot_path = None
        if self.screenshot_dir:
            shot_path = f"{self.screenshot_dir}/{poc_id}.png"
            try:
                self.browser.screenshot(shot_path)
            except Exception:
                shot_path = None

        # 3. Observe the resulting application state (spec: "Verify the
        #    resulting application state" / "Compare against the baseline").
        after = StateSnapshot.capture(self.victim_ctx, self.state_check_path)

        if after.semantic_hash != baseline.semantic_hash:
            ok(f"[CrossOriginValidator] CONFIRMED: {ep.method} {ep.url} via {technique.name}")
            return BrowserValidationResult(
                endpoint=ep.url, technique=technique.name,
                verdict=BrowserValidationVerdict.CONFIRMED,
                reason="application state changed following a real, browser-mediated cross-origin request",
                baseline_hash=baseline.semantic_hash, post_attack_hash=after.semantic_hash,
                poc_url=poc_url, screenshot_path=shot_path,
            )

        # 4. No state change. Distinguish PROTECTED (the browser attempted
        #    the navigation and the server's controls visibly held) from
        #    INCONCLUSIVE (we can't be sure the request was ever attempted,
        #    e.g. the PoC page itself failed to load/execute).
        reached_target = self._reached_target(ep)
        if reached_target:
            vprint(f"[CrossOriginValidator] PROTECTED: {ep.method} {ep.url} via {technique.name}")
            return BrowserValidationResult(
                endpoint=ep.url, technique=technique.name,
                verdict=BrowserValidationVerdict.PROTECTED,
                reason="browser executed the cross-origin request but no unauthorized state change occurred",
                baseline_hash=baseline.semantic_hash, post_attack_hash=after.semantic_hash,
                poc_url=poc_url, screenshot_path=shot_path,
            )

        return BrowserValidationResult(
            endpoint=ep.url, technique=technique.name,
            verdict=BrowserValidationVerdict.INCONCLUSIVE,
            reason="could not confirm the browser actually executed the cross-origin PoC",
            baseline_hash=baseline.semantic_hash, post_attack_hash=after.semantic_hash,
            poc_url=poc_url, screenshot_path=shot_path,
        )

    def _reached_target(self, ep: Endpoint) -> bool:
        """
        True if there's concrete evidence the browser actually dispatched
        the cross-origin request to `ep.url`, independent of which delivery
        mechanism the technique used:

          - top-frame navigation techniques (form_post*): the page's final
            URL is at the target origin/path, confirmed via
            `wait_for_navigation_away` rather than a guessed sleep;
          - background-request techniques (img/fetch 'no-cors'): the page
            never navigates away, so instead check every response the page
            observed (`track_responses`) for one matching the target's
            origin+path. The browser enforces CORS/opacity on the *body*
            of a no-cors response, not on whether the request was sent or
            whether this listener sees its status, so this is a reliable
            signal even when the page script itself can't read the result.

        Either signal alone is sufficient evidence the request reached the
        target (and, combined with "no state change", that it was blocked
        by the target's own controls rather than never attempted).
        """
        current = self.browser.current_url()
        target_prefix = ep.url.split("?")[0].rsplit("/", 1)[0]
        if current.startswith(target_prefix):
            return True

        target_path = ep.url.split("?")[0]
        for resp in self.browser.tracked_responses():
            if resp.get("url", "").split("?")[0] == target_path:
                return True
        return False
