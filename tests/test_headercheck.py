import pytest

import headercheck as hc


# --- check_hsts ------------------------------------------------------------

def test_hsts_strong():
    ok, notes = hc.check_hsts("max-age=31536000; includeSubDomains")
    assert ok and notes == []


def test_hsts_short_and_no_subdomains():
    ok, notes = hc.check_hsts("max-age=3600")
    assert not ok
    assert any("below 6 months" in n for n in notes)
    assert any("includeSubDomains" in n for n in notes)


def test_hsts_missing_max_age():
    ok, notes = hc.check_hsts("includeSubDomains")
    assert not ok and notes == ["no max-age"]


# --- check_csp -------------------------------------------------------------

def test_csp_flags_unsafe_inline():
    ok, notes = hc.check_csp("script-src 'unsafe-inline'")
    assert not ok and any("unsafe-inline" in n for n in notes)


def test_csp_clean():
    ok, notes = hc.check_csp("default-src 'self'; script-src 'self'")
    assert ok and notes == []


def test_csp_default_src_fallback_flags_wildcard():
    ok, notes = hc.check_csp("default-src *")
    assert not ok


# --- evaluate / grade ------------------------------------------------------

def _all_headers():
    return {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy": "default-src 'self'; script-src 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "permissions-policy": "geolocation=()",
        "cross-origin-opener-policy": "same-origin",
        "cross-origin-resource-policy": "same-origin",
    }


def test_evaluate_all_present_grades_high():
    checks = hc.evaluate(_all_headers())
    assert hc.grade(checks) in ("A+", "A")


def test_evaluate_empty_grades_f():
    assert hc.grade(hc.evaluate({})) == "F"


def test_evaluate_detects_version_leak():
    checks = hc.evaluate({"server": "nginx/1.25.3"})
    vd = next(c for c in checks if c.name == "version-disclosure")
    assert vd.present and not vd.ok


def test_evaluate_server_without_version_not_flagged():
    checks = hc.evaluate({"server": "cloudflare"})
    vd = next(c for c in checks if c.name == "version-disclosure")
    assert vd.ok


# --- meets -----------------------------------------------------------------

@pytest.mark.parametrize("g,minimum,ok", [
    ("A+", "B", True),
    ("B", "B", True),
    ("C", "B", False),
    ("F", "F", True),
    ("A", "A+", False),
])
def test_meets(g, minimum, ok):
    assert hc.meets(g, minimum) is ok
