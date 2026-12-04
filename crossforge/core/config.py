"""
core/config.py

Loads crossforge/config/{settings,scope,policies}.yaml, merges them with
CLI overrides, and produces a validated ScanConfig plus a ScopeGuard that
Stage 01 uses to enforce the authorized boundary for the rest of the run.
"""
from __future__ import annotations

import fnmatch
import os
from dataclasses import fields
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import yaml

from crossforge.core.models import ScanConfig

CONFIG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config")


def _load_yaml(path: str) -> Dict[str, Any]:
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a YAML mapping at the top level")
    return data


class ScopeViolation(Exception):
    """Raised when an operation would fall outside the authorized scope."""


class ScopeGuard:
    """
    Stage 01 scope enforcement (spec section 2A / 8.1).

    Every URL the orchestrator is about to touch — recon, endpoint analysis,
    or active validation — should go through `ScopeGuard.check(url)` first.
    No stage is permitted to bypass this.
    """

    def __init__(self, scope_cfg: Dict[str, Any], target: str):
        self.allowed_origins: List[str] = list(scope_cfg.get("allowed_origins") or [])
        self.allowed_paths: List[str] = list(scope_cfg.get("allowed_paths") or [])
        self.excluded_paths: List[str] = list(scope_cfg.get("excluded_paths") or [])
        self.excluded_domains: List[str] = list(scope_cfg.get("excluded_domains") or [])
        self.allowed_methods: List[str] = [
            m.upper() for m in (scope_cfg.get("allowed_methods") or ["GET", "POST"])
        ]
        self.require_human_approval: bool = bool(scope_cfg.get("require_human_approval", True))

        target_host = urlparse(target).hostname or ""
        if not self.allowed_origins:
            # No explicit scope file configured — fall back to "the target
            # host itself is the only authorized origin", which is the only
            # safe default for an agent being pointed at a single URL.
            self.allowed_origins = [target_host] if target_host else []

    def _host_allowed(self, host: str) -> bool:
        host = (host or "").lower()
        for pattern in self.allowed_origins:
            pattern = pattern.lower()
            if pattern == host or fnmatch.fnmatch(host, pattern):
                return True
        return False

    def check(self, url: str, method: str = "GET") -> None:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        path = parsed.path or "/"

        for pattern in self.excluded_domains:
            if fnmatch.fnmatch(host.lower(), pattern.lower()):
                raise ScopeViolation(f"{host} is explicitly excluded from scope")

        if not self._host_allowed(host):
            raise ScopeViolation(
                f"{host!r} is not in allowed_origins ({self.allowed_origins}) — "
                "add it to crossforge/config/scope.yaml before testing it"
            )

        if self.allowed_paths and not any(
            path.startswith(p) or fnmatch.fnmatch(path, p) for p in self.allowed_paths
        ):
            raise ScopeViolation(f"{path!r} is outside allowed_paths ({self.allowed_paths})")

        for excl in self.excluded_paths:
            if path.startswith(excl) or fnmatch.fnmatch(path, excl):
                raise ScopeViolation(f"{path!r} matches an excluded path ({excl!r})")

        if method.upper() not in self.allowed_methods:
            raise ScopeViolation(
                f"HTTP method {method!r} is not in allowed_methods ({self.allowed_methods})"
            )

    def is_in_scope(self, url: str, method: str = "GET") -> bool:
        try:
            self.check(url, method)
            return True
        except ScopeViolation:
            return False


def load_config(
    target: str,
    overrides: Optional[Dict[str, Any]] = None,
    config_dir: str = CONFIG_DIR,
) -> ScanConfig:
    """
    Build a ScanConfig for `target` from config/settings.yaml, then apply any
    CLI-supplied overrides (overrides always win). Unknown keys in the YAML
    file are ignored with a warning rather than crashing a run over a typo.
    """
    settings = _load_yaml(os.path.join(config_dir, "settings.yaml"))
    settings["target"] = target

    valid_fields = {f.name for f in fields(ScanConfig)}
    unknown = set(settings) - valid_fields - {"target"}
    if unknown:
        for k in sorted(unknown):
            settings.pop(k, None)

    if overrides:
        for k, v in overrides.items():
            if v is not None:
                settings[k] = v

    return ScanConfig(**settings)


def load_scope_guard(target: str, config_dir: str = CONFIG_DIR) -> ScopeGuard:
    scope_cfg = _load_yaml(os.path.join(config_dir, "scope.yaml"))
    return ScopeGuard(scope_cfg, target)


def load_policies(config_dir: str = CONFIG_DIR) -> Dict[str, Any]:
    return _load_yaml(os.path.join(config_dir, "policies.yaml"))
