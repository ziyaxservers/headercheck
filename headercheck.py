#!/usr/bin/env python3
"""headercheck - grade a site's HTTP security headers.

Fetches a URL, checks the main security headers, assigns a letter grade and can
emit text or JSON. Flags missing headers, weak HSTS, risky CSP sources and
version-leaking response headers. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import re
import ssl
import sys
import urllib.request
from dataclasses import dataclass, field

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0 Safari/537.36 headercheck/1.0")

VERSION_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                   "x-runtime", "x-generator"]
UNSAFE_CSP = {
    "script-src": ["*", "'unsafe-inline'", "'unsafe-eval'", "data:", "http:"],
    "object-src": ["*"],
    "frame-ancestors": ["*"],
    "base-uri": ["*"],
}


@dataclass
class Check:
    name: str
    present: bool
    value: str = ""
    ok: bool = False
    notes: list[str] = field(default_factory=list)


def fetch(url: str, timeout: float, insecure: bool) -> tuple[str, dict]:
    if "://" not in url:
        url = "https://" + url
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return r.geturl(), {k.lower(): v for k, v in r.headers.items()}


def check_hsts(v: str) -> tuple[bool, list[str]]:
    notes = []
    m = re.search(r"max-age=(\d+)", v.lower())
    if not m:
        return False, ["no max-age"]
    age = int(m.group(1))
    if age < 15552000:
        notes.append(f"max-age {age} is below 6 months")
    if "includesubdomains" not in v.lower():
        notes.append("missing includeSubDomains")
    return age >= 15552000, notes


def check_csp(v: str) -> tuple[bool, list[str]]:
    notes = []
    parsed = {}
    for d in v.split(";"):
        parts = d.split()
        if parts:
            parsed[parts[0].lower()] = [p.lower() for p in parts[1:]]
    for directive, bad in UNSAFE_CSP.items():
        srcs = parsed.get(directive) or (parsed.get("default-src") if directive.endswith("-src") else None)
        if srcs:
            for b in bad:
                if b in srcs:
                    notes.append(f"{directive} allows {b}")
    if "default-src" not in parsed and "script-src" not in parsed:
        notes.append("no default-src or script-src")
    return not notes, notes


def evaluate(headers: dict) -> list[Check]:
    checks: list[Check] = []

    def simple(name, validator=None, required_value=None):
        present = name in headers
        val = headers.get(name, "")
        ok, notes = False, []
        if present:
            if validator:
                ok, notes = validator(val)
            elif required_value:
                ok = val.lower().strip() in required_value
                if not ok:
                    notes = [f"expected one of {required_value}"]
            else:
                ok = True
        checks.append(Check(name, present, val, ok, notes))

    simple("strict-transport-security", check_hsts)
    simple("content-security-policy", check_csp)
    simple("x-content-type-options", required_value={"nosniff"})
    simple("x-frame-options", required_value={"deny", "sameorigin"})
    simple("referrer-policy")
    simple("permissions-policy")
    simple("cross-origin-opener-policy", required_value={"same-origin", "same-origin-allow-popups"})
    simple("cross-origin-resource-policy", required_value={"same-origin", "same-site"})

    leaks = [h for h in VERSION_HEADERS if h in headers and re.search(r"\d", headers[h])]
    checks.append(Check("version-disclosure", bool(leaks), ", ".join(f"{h}: {headers[h]}" for h in leaks),
                        ok=not leaks, notes=[f"{h} leaks a version" for h in leaks]))
    return checks


GRADES = ["F", "D", "C", "B", "A", "A+"]


def grade(checks: list[Check]) -> str:
    scored = [c for c in checks if c.name != "version-disclosure"]
    earned = sum(1 for c in scored if c.ok)
    pct = earned / len(scored) if scored else 0
    if any(c.name == "version-disclosure" and not c.ok for c in checks):
        pct -= 0.05
    for cutoff, g in [(0.95, "A+"), (0.85, "A"), (0.7, "B"), (0.5, "C"), (0.3, "D")]:
        if pct >= cutoff:
            return g
    return "F"


def meets(g: str, minimum: str) -> bool:
    """True if grade g is at least `minimum` on the F..A+ scale."""
    return GRADES.index(g) >= GRADES.index(minimum)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Grade a site's HTTP security headers.")
    ap.add_argument("url")
    ap.add_argument("-t", "--timeout", type=float, default=15.0)
    ap.add_argument("-k", "--insecure", action="store_true", help="skip TLS verification")
    ap.add_argument("-j", "--json", action="store_true")
    ap.add_argument("--min-grade", choices=GRADES, default="B",
                    help="lowest grade that still exits 0 (default: B)")
    args = ap.parse_args(argv)

    try:
        final_url, headers = fetch(args.url, args.timeout, args.insecure)
    except Exception as e:
        print(f"[!] fetch failed: {type(e).__name__}: {e}", file=sys.stderr)
        return 2

    checks = evaluate(headers)
    g = grade(checks)

    if args.json:
        print(json.dumps({
            "url": final_url, "grade": g,
            "checks": [c.__dict__ for c in checks],
        }, indent=2))
        return 0 if meets(g, args.min_grade) else 1

    print(f"[*] {final_url}")
    print(f"[*] grade: {g}\n")
    for c in checks:
        mark = "OK " if c.ok else ("-- " if not c.present else "!! ")
        if c.name == "version-disclosure":
            state = c.value[:70] if c.present else "none leaked"
        else:
            state = "absent" if not c.present else (c.value[:70] or "present")
        print(f"  [{mark}] {c.name:<28} {state}")
        for n in c.notes:
            print(f"          - {n}")
    return 0 if meets(g, args.min_grade) else 1


if __name__ == "__main__":
    sys.exit(main())
