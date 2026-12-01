# Contributing to `touchop`

Contributions, security reviews, and bug reports are welcome!

## Design Principles

1. **Zero third-party runtime dependencies**: Keep `touchop` 100% Python 3.9+ standard library so anyone can audit the entire codebase in minutes and install it anywhere without dependency sprawl.
2. **Default-deny security posture**: New `op` subcommands or flags must be explicitly allowlisted in `touchop/policy.py` with unit tests proving mutating commands and host file I/O remain blocked.
3. **Never log secrets**: Audit logs may record timestamps, peer IPs, HTTP status codes, exit codes, and command arguments, never `stdout`, `stdin`, or resolved secret values.

## Running Tests Locally

```bash
python3 -W error::ResourceWarning -m unittest discover -s tests -v
```

## Submitting a Pull Request

1. Fork the repository and create a topic branch off `main`.
2. Add or update unit/integration tests under `tests/`.
3. Ensure the full test suite passes with zero warnings.
4. Open a concise PR describing the motivation and any security implications.

For security vulnerabilities, please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
