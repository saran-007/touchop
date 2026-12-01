# Get `touchop`-ready

These are instructions for an AI coding agent to set up **touchop**, a zero-dependency, Touch ID-gated 1Password CLI (`op`) bridge from a remote machine (Fly.io Sprite, Linux VM, Docker container, WSL, or secondary Mac) to the user's primary Mac or Linux desktop over Tailscale or SSH.

Read once, then execute the steps. Pause only when the user needs to approve a biometric prompt, confirm which vaults to allowlist, or grant access on a remote host.

## When to use `touchop`

Use `touchop` when:
- The user wants remote AI agents or apps (`op read`, `op run`, `op inject`) to pull secrets from 1Password without storing a long-lived 1Password Service Account token on the remote disk.
- The user wants Mac Touch ID (or Linux PolKit) approval on their primary workstation whenever a remote machine reads a secret.
- The user wants automatic fallback to native `op` whenever `OP_SERVICE_ACCOUNT_TOKEN` or `OP_CONNECT_TOKEN` is set.

## Security rules for agents

1. **Never print `~/.config/touchop/token` to stdout or chat logs.** Transfer it with `--token-stdin`, `scp`, or `--token-file` (`chmod 600`).
2. **Always ask the user before widening `allowed_vaults`.** Prefer `--allow-vault <DevVault>` over unrestricted access when setting up remote agent VMs.
3. **Never bind to `0.0.0.0`.** Bind strictly to the host's Tailscale IPv4 (`100.x.y.z`) or `127.0.0.1` (for SSH reverse tunnels).
4. **Never attempt to bypass Touch ID or the optional confirmation dialog.** Wait for the user to approve on their workstation.

## 1. Install `touchop` (on both biometric host and remote client)

Check first: if `touchop --version` succeeds, skip installation.

macOS / Linux with Homebrew:
```sh
brew install saran-007/tap/touchop
```

Python (`uv` / `pipx` / `pip`):
```sh
uv tool install touchop
# or: pipx install touchop
# or: pip install touchop
```

Zero-dependency install (works anywhere Python 3.9+ is installed, including Fly.io Sprites and minimal containers):
```sh
git clone --depth 1 https://github.com/saran-007/touchop.git /tmp/touchop-install \
  && /tmp/touchop-install/scripts/install.sh \
  && rm -rf /tmp/touchop-install
```

## 2. Initialize the biometric host (user's primary Mac or Linux desktop)

Prerequisite on the host: 1Password Desktop is running with **Settings > Developer > Integrate with 1Password CLI** enabled, and `op` CLI is installed (`brew install 1password-cli`).

Tailscale transport (recommended):
```sh
touchop init-host \
  --allow-ip <CLIENT_TAILSCALE_IP> \
  --allow-vault "<DEV_VAULT_NAME>" \
  --account <ACCOUNT_SHORTHAND_OR_URL>
```

Optional per-request macOS Allow/Deny dialog (even during 1Password's ~10-minute unlock cache): add `--require-confirm`.

SSH reverse tunnel transport (no Tailscale required):
```sh
touchop init-host --bind 127.0.0.1 --allow-ip 127.0.0.1
```

On macOS, `init-host` automatically builds a headless `~/Applications/touchop.app` bundle (`LSUIElement=true`) with `AppIcon.icns` and loads the Aqua LaunchAgent (`dev.touchop.bridge`) so 1Password's Touch ID prompt shows **Allow touchop to get CLI access** with the custom `touchop` icon.

Verify host health (machine-readable):
```sh
touchop doctor --json
```

## 3. Initialize the remote client (Fly Sprite, Linux VM, container, or secondary Mac)

Pipe the host's `~/.config/touchop/token` over SSH or another encrypted channel without printing it:

```sh
# Example over SSH to a remote Linux box or secondary Mac
cat ~/.config/touchop/token | ssh <REMOTE_HOST> \
  'touchop init-client --url http://<HOST_TAILSCALE_IP>:18765 --token-stdin'
```

For SSH reverse tunnel mode (without Tailscale), connect with `-R 127.0.0.1:18765:127.0.0.1:18765` and pass `--url http://127.0.0.1:18765`.

For multi-host failover (primary Mac + backup Mac), pass `--url` multiple times.

Ensure `~/.local/bin` precedes `/usr/bin` and `/opt/homebrew/bin` in the remote `PATH` so `which op` resolves to `~/.local/bin/op`.

## 4. Verify end-to-end from the client

1. Health & PATH check (does not trigger Touch ID):
   ```sh
   touchop doctor --json
   op --version
   ```
2. Read-only policy check (must fail with `HTTP 403`):
   ```sh
   op item delete nonexistent-test-item
   ```
3. Live biometric check (tell the user to approve the Touch ID prompt on their host):
   ```sh
   op vault list
   ```

## 5. Day-to-day usage inside remote agents & apps

```sh
# Read a single secret
op read "op://Engineering-Dev/Postgres/password"

# Run a Node, Python, or Go app with secrets injected only in child process memory
# (secret values are automatically redacted as <concealed by touchop> in stdout/stderr)
op run --env-file=.env.tpl -- npm run dev
op run --env-file=.env.tpl -- uv run python app.py

# Inject into a local file on the client without touching host disk
op inject -i config.tpl.yml -o config.yml

# Bypass bridge and use native local `op` with a headless Service Account
OP_SERVICE_ACCOUNT_TOKEN=ops_... op read "op://Engineering-Dev/Postgres/password"
```

## Managing allowlists later (on the biometric host)

```sh
touchop allow-ip 100.64.0.30
touchop revoke-ip 100.64.0.30
touchop allow-vault "Engineering-Dev"
touchop revoke-vault "Engineering-Dev"
```

## Read next

- Repository & comparison table: https://github.com/saran-007/touchop
- Security model & threat boundaries: https://raw.githubusercontent.com/saran-007/touchop/main/SECURITY.md
- Agent skill (`SKILL.md`): https://raw.githubusercontent.com/saran-007/touchop/main/skills/touchop/SKILL.md
