"""
Unit tests for the XSRFProbe-derived word-boundary token-name matching in
engines/analysis/csrf_token_analyzer.py (see MIGRATION_NOTES.md: integration
of xsrfprobe/modules/Token.py's _is_csrf_name_match / isCSRField and
xsrfprobe/files/paramlist.py's HIGH/LOW_CONFIDENCE_CSRF_NAMES).
"""
import pytest

from crossforge.engines.analysis.csrf_token_analyzer import (
    _CUSTOM_CSRF_NAMES,
    _find_token_param_name,
    _is_csrf_name_match,
    _looks_like_token_value,
    is_csrf_field,
    register_custom_token_names,
)


@pytest.mark.parametrize("csrf_name,param_name,expected", [
    ("auth", "auth_token", True),
    ("auth", "csrf-auth", True),
    ("auth", "webauthn", False),       # substring but not a word-boundary segment
    ("token", "csrf_token", True),
    ("token", "tokenize", False),
    ("csrf", "X-CSRF-Token", True),
])
def test_word_boundary_matching(csrf_name, param_name, expected):
    assert _is_csrf_name_match(csrf_name, param_name) is expected


@pytest.mark.parametrize("name,value,expected", [
    # High-confidence names: name alone is sufficient, value irrelevant.
    ("csrfmiddlewaretoken", "short", True),
    ("authenticity_token", None, True),
    ("__RequestVerificationToken", "x", True),
    ("form_build_id", "x", True),
    # Low-confidence generic names: gated on the value looking like a token.
    ("auth", "on", False),              # boolean flag, not a token
    ("auth", "1", False),               # too short
    ("auth", "a1b2c3d4e5f6g7h8", True),  # mixes letters+digits, long enough
    ("hash", "dictionaryword", False),   # long but low character variety / no digit
    # Unrelated field names never match.
    ("username", "alice", False),
    ("webauthn_credential", "abcdef0123456789", False),
])
def test_is_csrf_field(name, value, expected):
    assert is_csrf_field(name, value) is expected


def test_looks_like_token_value():
    assert _looks_like_token_value(None) is False
    assert _looks_like_token_value("on") is False
    assert _looks_like_token_value("a1b2c3d4e5f6g7h8") is True
    assert _looks_like_token_value("f" * 32) is False       # long but single repeated char: no digit, distinct<12
    assert _looks_like_token_value("aaaaaaaaaaaaaaaaaaaa") is False  # long but no digit and distinct<12
    assert _looks_like_token_value("8f14e45fceea167a5a36dedd4bea2543") is True  # real-looking hex token


def test_find_token_param_name_prefers_high_confidence():
    # High-confidence match found even though a low-confidence name is also present.
    assert _find_token_param_name(["auth", "authenticity_token", "email"]) == "authenticity_token"


def test_find_token_param_name_falls_back_to_low_confidence():
    assert _find_token_param_name(["username", "auth", "email"]) == "auth"


def test_find_token_param_name_no_match():
    assert _find_token_param_name(["username", "email", "remember_me"]) == ""
    assert _find_token_param_name(None) == ""
    assert _find_token_param_name([]) == ""


def test_register_custom_token_names_extends_matcher():
    """ScanConfig.token_field_names (core/models.py __post_init__) feeds an
    operator-supplied field name in here, so a site's non-standard token
    field (not in any built-in list) gets name-alone-is-sufficient
    treatment too, not just the plain-membership _TOKEN_FIELD_NAMES check."""
    custom = "x-my-app-anti-forgery"
    assert not is_csrf_field(custom, "short")  # not registered yet
    try:
        register_custom_token_names([custom])
        assert is_csrf_field(custom, "short") is True
        assert is_csrf_field(f"{custom}-value", "short") is True  # word-boundary, not exact
        # Idempotent: re-registering doesn't duplicate the entry.
        register_custom_token_names([custom])
        assert _CUSTOM_CSRF_NAMES.count(custom) == 1
    finally:
        _CUSTOM_CSRF_NAMES.remove(custom)


def test_scanconfig_token_field_names_wires_into_both_matchers():
    """Regression test for a latent bug: ScanConfig.__post_init__ referenced
    _TOKEN_FIELD_NAMES with no import of it at all (dormant because
    token_field_names defaults to empty, so the branch was never
    exercised). Also verifies it now registers with the word-boundary
    matcher, not just the plain-membership set."""
    from crossforge.core.models import ScanConfig
    from crossforge.engines.analysis.csrf_token_analyzer import _TOKEN_FIELD_NAMES

    custom = "x-acme-csrf-guard"
    try:
        ScanConfig(target="http://example.test/", token_field_names=[custom])
        assert custom in _TOKEN_FIELD_NAMES
        assert is_csrf_field(custom, "short") is True
    finally:
        _TOKEN_FIELD_NAMES.discard(custom)
        if custom in _CUSTOM_CSRF_NAMES:
            _CUSTOM_CSRF_NAMES.remove(custom)
