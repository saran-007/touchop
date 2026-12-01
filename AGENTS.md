# AGENTS.md

Guidelines for AI coding agents working inside the `touchop` repository.

## Project invariants

1. **Zero external runtime dependencies**: Everything under `touchop/` must use only the Python 3.9+ standard library (`from __future__ import annotations`). Do not add third-party packages to `pyproject.toml` `dependencies`.
2. **Default-deny security policy**: All remote command validation lives in `touchop/policy.py`. Keep the allowlist strictly read-only, keep host file-I/O flags blocked (`-o`, `--out-file`, `-i`, `--in-file`, `--config`, `--env-file`, `--session`), and ensure vault allowlists cover `read`, `inject` stdin templates, `item`, `document`, and `vault get`.
3. **Never log or echo secrets**: `touchop/server.py` audit logs may only record UTC timestamps, peer IPs, HTTP status codes, exit codes, and command arguments. Never log `stdout`, `stdin`, bearer tokens, or resolved secret values.
4. **Never read `stdin` unconditionally in `touchop/shim.py`**: Only consume `stdin` for `op inject` (when `-i`/`--in-file` is not passed) so non-TTY agent/SSH callers never hang on open stdin pipes.
5. **No personal data in repo**: Never commit real Tailscale IPs (use `100.64.0.x` CGNAT documentation examples), private org domains, or personal vault names.

## Verification commands

Run before committing any change:

```bash
python3 -W error::ResourceWarning -m unittest discover -s tests -v
```

Test the zero-dependency installer into a temp directory:

```bash
TMP_INST=$(mktemp -d)
TOUCHOP_INSTALL_DIR="$TMP_INST/share" TOUCHOP_BIN_DIR="$TMP_INST/bin" ./scripts/install.sh
"$TMP_INST/bin/touchop" --version
rm -rf "$TMP_INST"
```

## Key files

- `touchop/config.py`: Config paths, atomic `0600` secret file writing, `op` and Tailscale binary auto-detection.
- `touchop/policy.py`: Pure, unit-tested security policy engine (IP/CIDR, command allowlist, blocked flags, vault policy).
- `touchop/server.py`: Threaded HTTP bridge server, sliding rate limiter, `tailscale whois`, macOS confirmation dialog, and audit logger.
- `touchop/shim.py`: Drop-in `op` client shim, `op run` memory injection + stdout/stderr secret masking, multi-host failover, native `op` fallback.
- `touchop/macos_app.py`: Builds signed headless `~/Applications/touchop.app` with `AppIcon.icns` so macOS Touch ID shows the `touchop` icon.
- `touchop/cli.py`: CLI entrypoints (`init-host`, `init-client`, `serve`, `allow-ip`, `revoke-ip`, `allow-vault`, `revoke-vault`, `doctor`, `uninstall`).
