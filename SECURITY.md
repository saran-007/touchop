# Security Model

`touchop` is designed around defense-in-depth for developers running AI coding agents or workloads on remote machines who want biometric gating on a trusted workstation instead of placing long-lived 1Password tokens on remote disks.

## Controls Enforced by the Host Bridge

1. **Private interface binding**: Binds to a single Tailscale IPv4 address (`100.x.y.z`) or `127.0.0.1` (never `0.0.0.0` by default).
2. **Peer IP / CIDR allowlist**: Rejects any request whose source IP is not in `allowed_ips`.
3. **Optional Tailscale identity verification**: When `allowed_tailscale_nodes` is configured, verifies the caller via `tailscale whois --json <peer_ip>`.
4. **Constant-time bearer token auth**: Requires a 256-bit random token (`chmod 600`) checked with `hmac.compare_digest`.
5. **Sliding-window rate limiting**: Limits requests per peer IP per minute (`rate_limit_per_minute`, default `60`).
6. **Default-deny per-command allowlist and canonical argv reconstruction**:
   - Allowed commands: `--version` (`-v`), `whoami`, `read`, `inject`, `account list/get`, `vault list/get`, `item list/get`, `document list/get`.
   - Every command accepts only an explicit set of read-only long flags (plus `-n` on `read`), validated value shapes, no duplicate flags, and exact positional counts. Any unknown flag, short-flag cluster (`-fo...`, `-no...`), attached-value short flag (`-o/path`, `-i/path`), or `=`-joined short flag (`-o=/path`) is rejected with `HTTP 403`.
   - The server executes ONLY the reconstructed canonical argv (`[pinned_op_bin, *canonical_args]`) with `cwd="/"`, never the raw caller argument list.
7. **No host filesystem I/O and startup-pinned `op_bin`**: File I/O, force, and config flags (`-o`/`--out-file`, `-i`/`--in-file`, `--file-mode`, `-f`/`--force`, `--config`, `--env-file`, `--session`, `--share-link`) are never on any command's allowlist, and `op_bin` is pinned at server startup so runtime edits to `host.json` cannot redirect execution. The client shim handles local `-i`, `-o`, and `--env-file` strictly on the remote machine.
8. **Vault allowlist (`allowed_vaults`)**: When configured, every `op://<vault>/...` URI (in arguments or `op inject` templates) and every `--vault` flag is checked against the allowlist before `op` is invoked.
9. **No shell execution**: Invokes the native `op` binary directly via `subprocess.run([op_bin, *args], shell=False)` with a minimal clean environment.
10. **Audit logging without secret leakage**: Logs UTC timestamp, peer IP, HTTP status, exit code, and command arguments only. Stdout, stdin, and secret values are never written to logs.
11. **Optional per-request macOS confirmation**: Enable `"require_confirm": true` (`touchop init-host --require-confirm`) to pop up an explicit native macOS Allow/Deny dialog on every remote request, even while 1Password Desktop's biometric unlock session (~10 minutes by default) is cached.

## What `touchop` Does NOT Protect Against

- **A compromised remote process seeing a secret you approved**: Once you approve a request for `op://Dev/API/token`, that specific secret value is delivered to the requesting process on the remote machine. Always pair `touchop` with `--allow-vault` so remote agents can only ever request non-sensitive/dev vaults.
- **Unencrypted LAN traffic if you bind to a non-Tailscale network interface**: Only bind to a Tailscale IP (encrypted by WireGuard) or `127.0.0.1` (tunneled over SSH or `tailscale serve` HTTPS).
- **1Password's cached unlock window**: By default, 1Password Desktop caches CLI biometric authorization for ~10 minutes. Tighten auto-lock in 1Password Settings > Security and/or enable `require_confirm: true` on the `touchop` host if you want approval on every single read.

## Reporting Vulnerabilities

Please open a private security advisory on GitHub or contact the repository maintainer directly rather than posting exploitable details in a public issue.
