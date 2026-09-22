# headercheck

Grade a site's HTTP security headers.

## Features

- checks HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer/Permissions-Policy
- checks Cross-Origin-Opener-Policy and Cross-Origin-Resource-Policy
- letter grade A+..F, version-disclosure detection
- text or JSON, configurable `--min-grade` CI exit code, standard library only

## Usage

```
    python headercheck.py https://example.com
    python headercheck.py example.com -j
    python headercheck.py example.com --min-grade A
```

Run `python headercheck.py -h` for all options.

## Requirements

Python 3.9+ and the standard library only (no third-party packages).
Running the tests needs `pytest` (`pip install pytest`).

## Tests

```
    python -m pytest -q
```

CI runs the suite on Python 3.9, 3.11 and 3.13 for every push and pull request.

## Scope / ethics

This is a security tool. Only use it against systems you own or are explicitly
authorised to test.

## Credits & license

Reworked from [juerkkil/secheaders](https://github.com/juerkkil/secheaders) by Jussi-Pekka Erkkila,
used under the MIT License. The original license text is kept in `LICENSE`.
This reworked version is a substantial rewrite; significant new code is
Copyright (c) 2026 and released under the same MIT License.
