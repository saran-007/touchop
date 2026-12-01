---
name: touchop
description: Set up, operate, and troubleshoot touchop, a Touch ID-gated 1Password CLI (op) bridge for remote Linux VMs, Fly.io Sprites, Docker containers, AI coding agents (Claude Code, Codex, Cursor, OpenClaw), and secondary Macs over Tailscale or SSH without storing 1Password credentials on remote disks. Use when the user asks to use 1Password CLI remotely with Touch ID or biometrics, run op read/op run on a remote VM or Sprite, bridge 1Password over Tailscale or SSH, configure touchop vault/IP allowlists, or debug touchop.
---

# touchop Skill

Use `touchop` to bridge `op read`, `op run`, `op inject`, and read-only `op` queries from remote machines to a primary Mac (Touch ID) or Linux desktop (PolKit) over Tailscale or an SSH reverse tunnel.

## Security invariants

- Never print `~/.config/touchop/token` in terminal output or replies. Transfer tokens via `--token-stdin` or `chmod 600` files over SSH/Tailscale.
- Never bind the host to `0.0.0.0`. Bind to the Tailscale IPv4 (`100.x.y.z`) or `127.0.0.1` (for SSH `-R` tunnels).
- Recommend `--allow-vault <vault>` when exposing the bridge to autonomous remote agents.
- Never try to bypass Touch ID or host confirmation prompts; notify the user to tap Touch ID on their workstation.

## Installing `touchop`

Check `touchop --version` first. If missing, install with one of:

```bash
# Homebrew (macOS / Linux)
brew install saran-007/tap/touchop

# uv / pipx / pip (PyPI)
uv tool install touchop
# or: pipx install touchop
# or: pip install touchop

# Zero-dependency fallback (Python 3.9+ stdlib only, works on Fly.io Sprites & minimal containers)
git clone --depth 1 https://github.com/saran-007/touchop.git /tmp/touchop-install \
  && /tmp/touchop-install/scripts/install.sh \
  && rm -rf /tmp/touchop-install
```

## Host setup (primary Mac or Linux desktop)

Ensure 1Password Desktop has **Settings > Developer > Integrate with 1Password CLI** enabled and `op` CLI is installed.

```bash
# Tailscale mode (auto-detects Tailscale IPv4)
touchop init-host \
  --allow-ip <CLIENT_TAILSCALE_IP> \
  --allow-vault "<VAULT_NAME>" \
  --account <ACCOUNT_SHORTHAND>

# Optional per-request macOS Allow/Deny dialog on top of Touch ID
touchop init-host --require-confirm ...

# SSH reverse tunnel mode (no Tailscale required)
touchop init-host --bind 127.0.0.1 --allow-ip 127.0.0.1
```

On macOS, `init-host` creates a headless `~/Applications/touchop.app` bundle (`LSUIElement=true`) with `AppIcon.icns` and loads the Aqua LaunchAgent (`dev.touchop.bridge`) so 1Password's Touch ID dialog shows **Allow touchop to get CLI access** with the custom `touchop` icon.

## Client setup (Fly.io Sprite, remote Linux VM, Docker, or secondary Mac)

```bash
# Pipe token from host without exposing it in argv or logs
cat ~/.config/touchop/token | ssh <REMOTE_HOST> \
  'touchop init-client --url http://<HOST_TAILSCALE_IP>:18765 --token-stdin'
```

Verify that `~/.local/bin` comes before `/usr/bin` and `/opt/homebrew/bin` on the client's `PATH`.

## Verification workflow

Run these checks in order:

```bash
# 1. Machine-readable health check (no Touch ID prompt)
touchop doctor --json

# 2. Confirm shim reaches host
op --version

# 3. Confirm read-only policy rejects mutations with HTTP 403
op item delete nonexistent-item

# 4. Trigger live Touch ID check (ask user to approve on host)
op vault list
```

## Running apps and fallback mode

```bash
# Inject secrets only in child process memory with automatic stdout/stderr masking
op run --env-file=.env.tpl -- npm run dev
op run --env-file=.env.tpl -- uv run python app.py

# Headless fallback to native `op` (when host Mac is offline or in CI)
OP_SERVICE_ACCOUNT_TOKEN=ops_... op read "op://Engineering-Dev/API/token"
```

## Common troubleshooting

- **`which op` points to `/usr/bin/op` or `/opt/homebrew/bin/op`**: Prepend `~/.local/bin` to `PATH` in `~/.zshrc` or `~/.bashrc`.
- **`HTTP 403: peer IP not allowed`**: Run `touchop allow-ip <CLIENT_IP>` on the biometric host.
- **`HTTP 403: vault not allowed by policy`**: Run `touchop allow-vault "<VAULT>"` on the host after confirming with the user.
- **`account is not signed in`**: Pass `--account <account.1password.com>` during `touchop init-host` when 1Password Desktop has multiple accounts.
- **Cannot reach host bridge**: Verify the host Mac is awake, Tailscale is connected (`tailscale status`), and `touchop doctor --json` passes on the host.
