"""
Regression test for Stage 02 discovery against a JS-rendered SPA/API-backed
app (no server-rendered <form> elements at all -- a React/Vue/Next.js
dashboard shell, same shape as a real-world target a user hit this bug
against). Before this fix, core/orchestrator.py's stage02_reconnaissance
used StaticCrawler alone: it would crawl the root page, find zero
server-side forms, and stop -- reporting "0 in-scope endpoint(s)" and
finishing the whole seven-stage run in well under a second, even though
SPADiscoveryEngine / JSMiningIntegrator / OpenAPISpecParser all already
existed as built, tested modules. They just were never wired into the live
orchestrator -- only into the excluded legacy orchestrator
(third_party/legacy_http_forgery_engines.py's _phase1_discovery).
"""
import json
import os
import socket
import subprocess
import sys
import time

import pytest

PORT = 3998


def _port_open(host, port, timeout=0.3):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


@pytest.fixture(scope="module")
def spa_server(tmp_path_factory):
    if _port_open("127.0.0.1", PORT):
        yield f"http://127.0.0.1:{PORT}/"
        return

    fixture_dir = tmp_path_factory.mktemp("spa_fixture")
    fixture_path = fixture_dir / "spa_fixture_server.py"
    fixture_path.write_text(f'''
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT_HTML = """<!doctype html><html><head><title>Dashboard</title></head>
<body><div id="root"></div><script src="/static/bundle.js"></script></body></html>"""

BUNDLE_JS = """
fetch("/api/profile").then(r=>r.json());
fetch("/api/profile/email",{{method:"POST"}});
axios.post("/api/settings/update", data);
"""

class H(BaseHTTPRequestHandler):
    def log_message(self, fmt, *a): pass
    def _send(self, code, body, ctype="text/html"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        if self.path == "/":
            self._send(200, ROOT_HTML)
        elif self.path == "/static/bundle.js":
            self._send(200, BUNDLE_JS, "application/javascript")
        elif self.path == "/api/profile":
            self._send(200, json.dumps({{"email": "x@example.com"}}), "application/json")
        else:
            self._send(404, "not found")
    def do_POST(self):
        self._send(200, json.dumps({{"status": "ok"}}), "application/json")

if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", {PORT}), H)
    srv.serve_forever()
''')
    proc = subprocess.Popen([sys.executable, "-I", str(fixture_path)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        if _port_open("127.0.0.1", PORT):
            break
        time.sleep(0.1)
    else:
        proc.terminate()
        pytest.skip("could not start the SPA fixture server")
    yield f"http://127.0.0.1:{PORT}/"
    proc.terminate()
    proc.wait(timeout=5)


def test_spa_app_with_no_server_forms_still_yields_endpoints(spa_server, tmp_path):
    from crossforge.core.orchestrator import CrossForgeOrchestrator

    orch = CrossForgeOrchestrator(spa_server, {
        "output_dir": str(tmp_path),
        "browser_validation": False,
        "crawl_limit": 20,
    })
    report_path = orch.run()

    assert os.path.exists(report_path)
    # This is the regression this test guards: before the fix, this was 0.
    assert len(orch.endpoints) > 0, (
        "Stage 02 found zero endpoints against a form-less SPA shell -- "
        "the SPA/JS-mining discovery fallback isn't firing."
    )
    discovered_urls = {ep.url for ep in orch.endpoints}
    assert any("/api/" in u for u in discovered_urls)
