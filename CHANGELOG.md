# Changelog

All notable changes to `touchop` are documented in this file.

## [0.1.0] - 2026-12-01

### Added
- Hardened biometric host bridge (`touchop/server.py`) with private IP binding, IP/CIDR allowlist, optional `tailscale whois` node verification, 256-bit bearer token auth, sliding-window rate limiting, and secret-free audit logging.
- Strict read-only policy engine (`touchop/policy.py`) blocking mutating `op` subcommands and host file I/O flags (`-o`, `-i`, `--config`, `--env-file`, `--session`), plus optional `--allow-vault` enforcement across `op read`, `op inject`, `op item`, `op document`, and `op vault`.
- Drop-in cross-runtime `op` client shim (`touchop/shim.py`) with local `op run` secret injection and live stdout/stderr secret masking (`<concealed by touchop>`), local `-i`/`-o` handling, multi-host URL failover, safe non-TTY `stdin` handling, and automatic fallback to native `op` when `OP_SERVICE_ACCOUNT_TOKEN` or `OP_CONNECT_TOKEN` is set.
- Unified CLI (`touchop/cli.py`): `init-host`, `init-client`, `serve`, `allow-ip`, `revoke-ip`, `allow-vault`, `revoke-vault`, `doctor`, and `uninstall`.
- Native macOS `~/Applications/touchop.app` headless bundle builder (`touchop/macos_app.py`) with transparent retina `AppIcon.icns` so 1Password Touch ID prompts display the **touchop** app name and icon.
- Zero-dependency installer (`scripts/install.sh`) and full `unittest` policy + end-to-end integration test suite.
