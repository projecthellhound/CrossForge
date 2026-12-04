"""
Integration test for Stage 06 (browser-mediated CONFIRMED/PROTECTED
classification) against tests/vulnerable_labs/realistic_app.py, a fixture
with a real login flow and both a vulnerable and a token-protected
state-changing endpoint.

This is the end-to-end proof that CrossOriginValidator correctly tells
"the request was never attempted" apart from "the request was attempted
and the target's CSRF control held" -- which depends on the Victim
Engine's browser and Playwright's event dispatch being driven correctly
(see the long comment on VictimBrowserEngine.wait_for_navigation_away /
.wait() for the bug this regression-tests: a plain time.sleep() blocks
Playwright's sync-API event dispatch loop, so a navigation the browser
already completed can appear not to have happened yet).

Requires Playwright + a Chromium build; skipped automatically if either
is unavailable in this environment.
"""
import os
import socket
import subprocess
import sys
import time

import pytest

FIXTURE = os.path.join(os.path.dirname(__file__), "..", "vulnerable_labs", "realistic_app.py")
PORT = 5051  # distinct from the XSRFProbe fixture's 5000 and any dev instance on 5050


def _port_open(host, port, timeout=0.3):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _playwright_ready():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            browser.close()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _playwright_ready(), reason="playwright/chromium not available")


@pytest.fixture(scope="module")
def realistic_server():
    if _port_open("127.0.0.1", PORT):
        yield f"http://127.0.0.1:{PORT}/"
        return
    proc = subprocess.Popen([sys.executable, FIXTURE, str(PORT)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        if _port_open("127.0.0.1", PORT):
            break
        time.sleep(0.1)
    else:
        proc.terminate()
        pytest.skip(f"could not start {FIXTURE}")
    yield f"http://127.0.0.1:{PORT}/"
    proc.terminate()
    proc.wait(timeout=5)


def test_confirmed_and_protected_classification(realistic_server):
    from crossforge.core.config import load_config
    from crossforge.core.models import BrowserValidationVerdict, Endpoint, Technique, TechniqueTier
    from crossforge.engines.attacker.origin_server import AttackerOriginServer
    from crossforge.engines.victim.browser_manager import VictimBrowserEngine
    from crossforge.engines.victim.session_manager import VictimContext
    from crossforge.modules.validation.cross_origin_validator import CrossOriginValidator

    cfg = load_config(realistic_server, {
        "victim_username": "victim",
        "victim_password": "hunter2",
        "browser_headless": True,
    })

    vctx = VictimContext(cfg)
    assert vctx.authenticate()

    browser = VictimBrowserEngine(headless=True)
    browser.launch()
    browser.seed_from_http_session(vctx.session, realistic_server)

    attacker = AttackerOriginServer(bind_host="127.0.0.1", bind_port=0)
    attacker.start()

    try:
        validator = CrossOriginValidator(
            victim_ctx=vctx, browser=browser, attacker=attacker,
            state_check_path="/api/profile",
        )
        tech = Technique("form_post_no_token", TechniqueTier.T2_VALIDATE, "no token check", 10)

        vuln_ep = Endpoint(url=f"{realistic_server}api/profile/email", method="POST")
        r_vuln = validator.validate(vuln_ep, tech, {"email": "attacker-controlled@evil.example"})
        assert r_vuln.verdict == BrowserValidationVerdict.CONFIRMED, r_vuln.reason

        prot_ep = Endpoint(url=f"{realistic_server}api/profile/email-protected", method="POST")
        r_prot = validator.validate(prot_ep, tech, {"email": "attacker-controlled-2@evil.example"})
        assert r_prot.verdict == BrowserValidationVerdict.PROTECTED, r_prot.reason
    finally:
        attacker.stop()
        browser.close()
