"""
Smoke tests: the package imports cleanly and the orchestrator can run a
full seven-stage assessment (without browser validation) against the local
vulnerable test fixture. Run with: pytest tests/unit/test_smoke.py
"""
import subprocess
import sys
import time
import os
import socket
import tempfile

import pytest

FIXTURE = os.path.join(os.path.dirname(__file__), "..", "vulnerable_labs", "test_server.py")


def _port_open(host, port, timeout=0.3):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


@pytest.fixture(scope="module")
def vulnerable_server():
    if _port_open("127.0.0.1", 5000):
        yield "http://127.0.0.1:5000/"
        return
    proc = subprocess.Popen([sys.executable, FIXTURE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        if _port_open("127.0.0.1", 5000):
            break
        time.sleep(0.1)
    else:
        proc.terminate()
        pytest.skip("could not start tests/vulnerable_labs/test_server.py")
    yield "http://127.0.0.1:5000/"
    proc.terminate()
    proc.wait(timeout=5)


def test_package_imports():
    import crossforge.main  # noqa: F401
    import crossforge.core.orchestrator  # noqa: F401


def test_full_pipeline_against_fixture(vulnerable_server, tmp_path):
    from crossforge.core.orchestrator import CrossForgeOrchestrator

    orch = CrossForgeOrchestrator(vulnerable_server, {
        "output_dir": str(tmp_path),
        "browser_validation": False,
        "crawl_limit": 20,
    })
    report_path = orch.run()

    assert os.path.exists(report_path)
    assert len(orch.endpoints) > 0
    assert len(orch.findings) > 0
    # every discovered endpoint should at least reach Stage 4's POTENTIAL grade
    assert all(f.verification_grade for f in orch.findings)


def test_attacker_origin_serves_and_records():
    from crossforge.engines.attacker.origin_server import AttackerOriginServer, build_html_poc
    from crossforge.core.models import Endpoint
    import urllib.request

    ep = Endpoint(url="http://target.example/profile/email", method="POST")
    page = build_html_poc(ep, "form_post", {"email": "attacker@evil.example"})

    srv = AttackerOriginServer(bind_host="127.0.0.1", bind_port=0)
    srv.start()
    try:
        url = srv.add_page("/poc", page)
        data = urllib.request.urlopen(url, timeout=3).read().decode()
        assert "form" in data.lower()
        assert len(srv.requests_to("/poc")) == 1
    finally:
        srv.stop()
