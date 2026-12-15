# headercheck

Grade a site's HTTP security headers.

## Features

- checks HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer/Permissions-Policy
- letter grade A+..F, version-disclosure detection
- text or JSON, CI exit code, standard library only

## Usage

```
    python headercheck.py https://example.com
    python headercheck.py example.com -j
```

Run `python headercheck.py -h` for all options.

## Requirements

Python 3.9+ and the standard library only (no third-party packages).

## Scope / ethics

This is a security tool. Only use it against systems you own or are explicitly
authorised to test.

## Credits & license

Reworked from [juerkkil/secheaders](https://github.com/juerkkil/secheaders) by Jussi-Pekka Erkkila,
used under the MIT License. The original license text is kept in `LICENSE`.
This reworked version is a substantial rewrite; significant new code is
Copyright (c) 2026 and released under the same MIT License.
