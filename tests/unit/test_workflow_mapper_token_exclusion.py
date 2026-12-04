"""
Regression test for the word-boundary CSRF-field exclusion in
BaselineWorkflowMapper._infer_base_data (modules/reconnaissance/workflow_mapper.py).

Before this fix, the only exclusion was a plain-membership check against
the small fixed _TOKEN_FIELD_NAMES set, so a framework-specific token
field not in that set (e.g. Rails' authenticity_token) would be treated
as ordinary form data and assigned a garbage "csrftest" value, corrupting
the baseline this mapper builds for Stage 05/06. See MIGRATION_NOTES.md /
"Still open": XSRFProbe word-boundary matching integration.
"""
from crossforge.core.models import ScanConfig
from crossforge.modules.reconnaissance.workflow_mapper import BaselineWorkflowMapper


def _mapper():
    return BaselineWorkflowMapper(victim=None, cfg=ScanConfig(target="http://example.test/"))


def test_excludes_framework_token_not_in_fixed_name_set():
    # authenticity_token (Rails) is in the fixed _TOKEN_FIELD_NAMES set already;
    # form_build_id (Drupal) and __RequestVerificationToken (ASP.NET) are NOT,
    # and only the word-boundary matcher catches them.
    html = (
        '<form>'
        '<input name="email" value="victim@example.com">'
        '<input name="form_build_id" value="form-xyz123456789abcdef">'
        '<input name="__RequestVerificationToken" value="tokxyz123456789abcdef">'
        '<input name="amount" value="100">'
        '</form>'
    )
    data = _mapper()._infer_base_data(html)
    assert data == {"email": "victim@example.com", "amount": "100"}
    assert "form_build_id" not in data
    assert "__RequestVerificationToken" not in data


def test_keeps_generic_named_field_whose_value_does_not_look_like_a_token():
    # "token" is a low-confidence generic name; a short/boolean-ish value
    # should NOT be excluded, since it's probably not a real anti-CSRF token.
    html = (
        '<form>'
        '<input name="token" value="1">'
        '<input name="quantity" value="3">'
        '</form>'
    )
    data = _mapper()._infer_base_data(html)
    assert data == {"token": "1", "quantity": "3"}


def test_bs4_fallback_branch_applies_same_exclusion(monkeypatch):
    # Force the non-regex (BeautifulSoup) branch and confirm it excludes
    # the same way -- the regex branch only runs when re.finditer matches,
    # so this exercises the "else" path directly.
    import crossforge.modules.reconnaissance.workflow_mapper as wm
    monkeypatch.setattr(wm.re, "finditer", lambda *a, **k: iter(()))
    html = (
        '<input name="email" value="victim@example.com" type="text">'
        '<input name="nonce" value="noncexyz123456789" type="hidden">'
    )
    data = _mapper()._infer_base_data(html)
    assert data == {"email": "victim@example.com"}
    assert "nonce" not in data
