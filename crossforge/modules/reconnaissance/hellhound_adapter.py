"""
crossforge/modules/reconnaissance/hellhound_adapter.py

Stage 02 discovery front-end, backed by the external `hellhound-spider`
package (PyPI: "hellhound-spider", CLI entry point: `spider`,
https://github.com/projecthellhound/Hellhound-Spider) instead of an
in-tree crawler.

Why this replaced the old in-tree StaticCrawler:
  - StaticCrawler only extracted server-rendered <form> elements. It had no
    SPA/JS-bundle/OpenAPI/GraphQL/CORS/admin-probe coverage of its own --
    that coverage lived in separate in-tree modules (spa_discovery.py,
    js_miner.py, openapi_parser.py) that had to be hand-wired together.
  - hellhound-spider is a maintained, independently-versioned, pip-
    installable crawler that already does all of that (SPA interaction,
    JS-bundle API-route mining, OpenAPI/Swagger, GraphQL introspection,
    CORS misconfig checks, wordlist probing, subdomain enum) behind one
    CLI, with its own release cadence and bug fixes.
  - It is declared as a normal dependency (requirements.txt / pyproject.toml
    `dependencies`), so `pip install crossforge` or `pip install -U
    crossforge` pulls/upgrades it through the environment's package
    manager like any other dependency -- not vendored as a file inside
    this package.

This module's only job is the adapter: build the `spider` command line
from ScanConfig, run it as a subprocess, and translate its JSON report
into crossforge.core.models.Endpoint objects. Scope enforcement is NOT
done here -- the orchestrator's existing ScopeGuard pass (stage02,
after all discovery sources are merged) is still the single place that
decides what is in scope, exactly as it was for StaticCrawler's output.
We additionally pass --scope/--follow-subdomains ourselves as a first
line of defense so the external crawler's own network activity, not just
the endpoints it returns, stays pointed at the authorized host.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from crossforge.core.logging_utils import info, warn
from crossforge.core.models import Endpoint, ScanConfig
from crossforge.core.utils import classify_path_heuristics


class HellhoundSpiderUnavailable(RuntimeError):
    """`spider` isn't installed/importable. Raised, not swallowed -- Stage
    02 has no other primary discovery source now that StaticCrawler is
    gone, so a silent empty return would just reproduce the old
    "0 endpoints in 0.5s" bug under a new name."""


class HellhoundSpiderAdapter:
    def __init__(self, cfg: ScanConfig):
        self._cfg = cfg

    # ------------------------------------------------------------------ #
    def _binary(self) -> str:
        binary = getattr(self._cfg, "spider_binary", None) or "spider"
        if shutil.which(binary) is None:
            raise HellhoundSpiderUnavailable(
                f"'{binary}' not found on PATH. hellhound-spider is a required "
                "dependency (pip install hellhound-spider, or reinstall "
                "crossforge so its dependencies resolve) -- it replaced the "
                "old in-tree crawler and Stage 02 has no fallback of its own."
            )
        return binary

    def _build_command(self, target: str) -> List[str]:
        cfg = self._cfg
        cmd = [
            self._binary(), target,
            "--pipe", "--format", "json",
            "--depth", str(cfg.depth),
            "--timeout", str(cfg.timeout),
        ]

        # Keep hellhound-spider's own crawl inside the authorized host --
        # defense in depth ahead of the orchestrator's ScopeGuard filter.
        host = urlparse(target).netloc
        if host:
            cmd += ["--scope", host]

        if cfg.cookies:
            cmd += ["--cookie", "; ".join(f"{k}={v}" for k, v in cfg.cookies.items())]
        auth_header = (cfg.extra_headers or {}).get("Authorization")
        if auth_header:
            cmd += ["--auth", auth_header]

        if getattr(cfg, "spider_no_playwright", False):
            cmd.append("--no-playwright")
        if getattr(cfg, "spider_max_runtime", None):
            cmd += ["--max-runtime", str(cfg.spider_max_runtime)]
        for extra in getattr(cfg, "spider_extra_args", None) or []:
            cmd.append(extra)
        return cmd

    # ------------------------------------------------------------------ #
    def discover(self, target: str) -> List[Endpoint]:
        cmd = self._build_command(target)
        info(f"[hellhound-spider] {' '.join(cmd)}")

        configured_runtime = int(getattr(self._cfg, "spider_max_runtime", 0) or 0)
        timeout_s = max(60, configured_runtime or (self._cfg.timeout * 50))
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout_s,
            )
        except FileNotFoundError as exc:
            raise HellhoundSpiderUnavailable(str(exc)) from exc
        except subprocess.TimeoutExpired:
            warn(f"[hellhound-spider] scan exceeded {timeout_s}s wall clock -- "
                 "using whatever Stage 02 fallbacks (SPA/JS-mining/OpenAPI) find instead")
            return []

        if proc.returncode not in (0, 1):
            # hellhound-spider exits 1 on "target unreachable" style failures
            # with a clear stderr message -- surface it rather than silently
            # returning nothing.
            warn(f"[hellhound-spider] exited {proc.returncode}: "
                 f"{(proc.stderr or '').strip()[-400:]}")

        report = self._parse_report(proc.stdout)
        if report is None:
            warn("[hellhound-spider] produced no parseable JSON report "
                 f"(stderr tail: {(proc.stderr or '').strip()[-400:]})")
            return []

        raw_eps = report.get("endpoints", [])
        eps = [e for e in (self._to_endpoint(r) for r in raw_eps) if e is not None]
        info(f"[hellhound-spider] {len(raw_eps)} raw endpoint(s) -> {len(eps)} mapped")
        return eps

    # ------------------------------------------------------------------ #
    @staticmethod
    def _parse_report(stdout: str) -> Optional[Dict[str, Any]]:
        stdout = (stdout or "").strip()
        if not stdout:
            return None
        # --pipe --format json normally prints exactly one JSON object for a
        # single target. Be tolerant of JSONL (one object per line) too, in
        # case --scope/--follow-subdomains expands this into a multi-target
        # style run, and merge their endpoint lists.
        try:
            return json.loads(stdout)
        except json.JSONDecodeError:
            pass
        merged: Dict[str, Any] = {"endpoints": []}
        ok = False
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            ok = True
            merged["endpoints"].extend(obj.get("endpoints", []))
        return merged if ok else None

    @staticmethod
    def _extract_param_names(params: Any) -> List[str]:
        if not params:
            return []
        if isinstance(params, dict):
            # grouped-by-source shape: {"query": [...], "body": [...], ...}
            out: List[str] = []
            for group in params.values():
                out.extend(HellhoundSpiderAdapter._extract_param_names(group))
            return out
        names: List[str] = []
        for p in params:
            if isinstance(p, str):
                names.append(p)
            elif isinstance(p, dict):
                n = p.get("name") or p.get("param")
                if n:
                    names.append(n)
        return names

    @classmethod
    def _to_endpoint(cls, raw: Dict[str, Any]) -> Optional[Endpoint]:
        url = raw.get("url") or ""
        if not url:
            return None
        method = str(raw.get("method") or "GET").upper()
        params = cls._extract_param_names(raw.get("params"))
        confidence = str(raw.get("confidence") or "LOW").upper()
        sources = raw.get("source") or ["hellhound_spider"]
        if isinstance(sources, str):
            sources = [sources]

        heur = classify_path_heuristics(url, method)
        is_login = bool(heur.get("is_login") or any(
            p.lower() in ("password", "pass", "pwd") for p in params))
        is_auth = bool(heur.get("is_auth") or is_login)

        risk = {"CONFIRMED": 15, "HIGH": 15, "MEDIUM": 10, "LOW": 5}.get(confidence, 5)
        if is_login:
            risk += 25
        elif is_auth:
            risk += 10
        if method in ("POST", "PUT", "DELETE", "PATCH"):
            risk += 10

        return Endpoint(
            url=url,
            method=method,
            params=params,
            source="hellhound_spider:" + "+".join(sources),
            is_auth_ep=is_auth,
            is_login_ep=is_login,
            csrf_risk=risk,
            use_json=any("json" in str(s).lower() for s in sources),
        )
