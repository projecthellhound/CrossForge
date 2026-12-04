#!/usr/bin/env python3
"""
A small, realistic login + state-change test fixture for CrossForge's
Stage 03/05/06 browser-mediated validation, built because the XSRFProbe
fixture (test_server.py) has no real login flow or readable state.

Endpoints:
  GET  /login              -- login form
  POST /login              -- sets session cookie on valid creds (username=victim, password=hunter2)
  GET  /                    -- home page; shows "Dashboard" + logout link when authenticated
  GET  /api/profile         -- JSON: {"email": "<current email>"} for the caller's session
  POST /api/profile/email   -- VULNERABLE: changes the session's email with NO CSRF protection at all
  POST /api/profile/email-protected -- PROTECTED: requires a per-session synchronizer token

Run with: python3 realistic_app.py [port]
"""
import json
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlparse

HOST = "127.0.0.1"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 5050

SESSIONS = {}   # sid -> {"authenticated": bool, "email": str, "csrf_token": str}


def _new_session():
    sid = secrets.token_hex(16)
    SESSIONS[sid] = {"authenticated": False, "email": "victim@example.com", "csrf_token": secrets.token_hex(16)}
    return sid


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    # -- helpers -----------------------------------------------------
    def _sid(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        if "sid" in cookie and cookie["sid"].value in SESSIONS:
            return cookie["sid"].value
        return None

    def _session(self, create=True):
        sid = self._sid()
        if sid:
            return sid, SESSIONS[sid]
        if create:
            sid = _new_session()
            return sid, SESSIONS[sid]
        return None, None

    def _send(self, code, body, content_type="text/html; charset=utf-8", set_cookie=None):
        encoded = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        if set_cookie:
            self.send_header("Set-Cookie", f"sid={set_cookie}; Path=/; SameSite=Lax")
        self.end_headers()
        self.wfile.write(encoded)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        ctype = self.headers.get("Content-Type", "")
        if "application/json" in ctype:
            try:
                return json.loads(raw)
            except Exception:
                return {}
        return {k: v[0] for k, v in parse_qs(raw).items()}

    # -- routes --------------------------------------------------------
    def do_GET(self):
        path = urlparse(self.path).path
        sid, sess = self._session(create=True)
        new_cookie = sid if not self._sid() else None

        if path == "/login":
            body = """<!doctype html><html><body>
            <h1>Log in</h1>
            <form method="POST" action="/login">
              <input type="text" name="username">
              <input type="password" name="password">
              <button type="submit">Log in</button>
            </form>
            </body></html>"""
            self._send(200, body, set_cookie=new_cookie)
            return

        if path == "/":
            if sess["authenticated"]:
                body = f"""<!doctype html><html><body>
                <h1>Dashboard</h1>
                <p>Welcome, you are authenticated.</p>
                <p>Current email: {sess['email']}</p>
                <a href="/logout">logout</a>
                </body></html>"""
            else:
                body = """<!doctype html><html><body>
                <h1>Welcome</h1><a href="/login">log in</a>
                </body></html>"""
            self._send(200, body, set_cookie=new_cookie)
            return

        if path == "/api/profile":
            if not sess["authenticated"]:
                self._send(401, json.dumps({"error": "not authenticated"}), "application/json")
                return
            self._send(200, json.dumps({
                "email": sess["email"],
                "csrf_token": sess["csrf_token"],
            }), "application/json", set_cookie=new_cookie)
            return

        self._send(404, "not found")

    def do_POST(self):
        path = urlparse(self.path).path

        if path == "/login":
            data = self._read_body()
            sid, sess = self._session(create=True)
            if data.get("username") == "victim" and data.get("password") == "hunter2":
                sess["authenticated"] = True
                self._send(303, "", set_cookie=sid)
                self.send_header("Location", "/")
            else:
                self._send(401, "<h1>invalid credentials</h1>", set_cookie=sid)
            return

        sid, sess = self._session(create=False)
        if sid is None or not sess["authenticated"]:
            self._send(401, json.dumps({"error": "not authenticated"}), "application/json")
            return

        if path == "/api/profile/email":
            # VULNERABLE: no CSRF token check whatsoever.
            data = self._read_body()
            new_email = data.get("email")
            if new_email:
                sess["email"] = new_email
            self._send(200, json.dumps({"status": "ok", "email": sess["email"]}), "application/json")
            return

        if path == "/api/profile/email-protected":
            # PROTECTED: synchronizer-token pattern.
            data = self._read_body()
            token = data.get("csrf_token", "")
            if token != sess["csrf_token"]:
                self._send(403, json.dumps({"error": "invalid csrf token"}), "application/json")
                return
            new_email = data.get("email")
            if new_email:
                sess["email"] = new_email
            self._send(200, json.dumps({"status": "ok", "email": sess["email"]}), "application/json")
            return

        self._send(404, "not found")


if __name__ == "__main__":
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"realistic_app listening on http://{HOST}:{PORT}")
    srv.serve_forever()
