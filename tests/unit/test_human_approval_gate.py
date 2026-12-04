"""
Regression test for the Stage 05/06 human-approval gate
(core/orchestrator.py's _confirm_active_validation).

Spec section 8 ("Security & Execution Requirements") requires a human
approval gate before active, state-changing validation against the
target; ScopeGuard already loaded scope.yaml's require_human_approval,
but nothing in the live pipeline ever checked it -- Stage 05/06 would
fire real forged cross-origin requests through a live, authenticated
session unconditionally. Also covers the CLI's --yes/-y override and
the non-interactive (no TTY) safe-decline path, which must never block
waiting for input in a scheduled/headless run.
"""
from unittest.mock import patch

import pytest

from crossforge.core.config import ScopeGuard
from crossforge.core.models import ScanConfig
from crossforge.core.orchestrator import CrossForgeOrchestrator


def _orch(assume_yes=False, require_human_approval=True):
    orch = CrossForgeOrchestrator("http://127.0.0.1:1/", {
        "assume_yes": assume_yes,
        "browser_validation": False,
    })
    orch.scope = ScopeGuard({"require_human_approval": require_human_approval}, orch.cfg.target)
    return orch


def test_gate_skipped_when_require_human_approval_is_false():
    orch = _orch(assume_yes=False, require_human_approval=False)
    assert orch._confirm_active_validation(3) is True


def test_gate_skipped_when_assume_yes_is_set():
    orch = _orch(assume_yes=True, require_human_approval=True)
    assert orch._confirm_active_validation(3) is True


def test_gate_declines_without_hanging_when_not_a_tty():
    orch = _orch(assume_yes=False, require_human_approval=True)
    with patch("sys.stdin.isatty", return_value=False):
        assert orch._confirm_active_validation(3) is False


def test_gate_accepts_explicit_yes_at_prompt():
    orch = _orch(assume_yes=False, require_human_approval=True)
    with patch("sys.stdin.isatty", return_value=True), \
         patch("builtins.input", return_value="yes"):
        assert orch._confirm_active_validation(3) is True


def test_gate_declines_anything_other_than_yes():
    orch = _orch(assume_yes=False, require_human_approval=True)
    with patch("sys.stdin.isatty", return_value=True), \
         patch("builtins.input", return_value="n"):
        assert orch._confirm_active_validation(3) is False


def test_gate_declines_on_eof_or_interrupt():
    orch = _orch(assume_yes=False, require_human_approval=True)
    with patch("sys.stdin.isatty", return_value=True), \
         patch("builtins.input", side_effect=EOFError):
        assert orch._confirm_active_validation(3) is False
