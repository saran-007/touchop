# Security Model

`touchop` is designed around defense-in-depth for developers running AI coding agents or workloads on remote machines who want biometric gating on a trusted workstation instead of placing long-lived 1Password tokens on remote disks.

## Controls Enforced by the Host Bridge

1. **Private interface binding**: Binds to a single Tailscale IPv4 address (`100.x.y.z`) or `127.0.0.1` (never `0.0.0.0` by default).
2. **Peer IP / CIDR allowlist**: Rejects any request whose source IP is not in `allowed_ips`.
3. **Optional Tailscale identity verification**: When `allowed_tailscale_nodes` is configured, verifies the caller via `tailscale whois --json <peer_ip>`.
4. **Constant-time bearer token auth**: Requires a 256-bit random token (`chmod 600`) checked with `hmac.compare_digest`.
5. **Sliding-window rate limiting**: Limits requests per peer IP per minute (`rate_limit_per_minute`, default `60`).
6. **Strict read-only command allowlist**:
   - Allowed: `--version`, `-v`, `whoami`, `read`, `inject`, `account list/get`, `vault list/get`, `item list/get`, `document list/get`.
   - Blocked: all mutating, destructive, administrative, and execution subcommands (`item create/edit/delete`, `vault delete`, `run`, `signin`, `signout`, `user`, `service-account`, etc.).
7. **No host filesystem I/O**: Flags such as `-o`, `--out-file`, `-i`, `--in-file`, `--config`, `--env-file`, and `--session` are rejected by the host. The client shim handles local `-i`, `-o`, and `--env-file` strictly on the remote machine.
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
