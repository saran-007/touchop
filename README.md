<p align="center">
  <img src="assets/icon.png" alt="touchop icon" width="128" height="128" />
</p>

<h1 align="center">touchop</h1>

<p align="center">
  <strong>Touch ID-gated 1Password CLI (<code>op</code>) bridge for remote VMs, containers, AI coding agents, and secondary machines.</strong>
</p>

<p align="center">
  Zero dependencies · Python 3.9+ stdlib · Tailscale or SSH tunnel · Read-only + vault allowlists · MIT License
</p>

---

## Why `touchop`?

On a local Mac or Linux desktop, `op read` and `op run` talk to the 1Password Desktop app and prompt for **Touch ID** (or PolKit biometrics). On a remote Linux VM (Fly.io Sprites, EC2, Hetzner, Docker, WSL) or a headless secondary Mac running AI coding agents (Claude Code, Codex, Cursor, OpenClaw), there is no local biometric sensor.

Usually you have to put a long-lived 1Password Service Account token on the remote disk. `touchop` gives you another option:

- **Your 1Password credentials never touch the remote machine.**
- The remote machine installs a drop-in `op` shim on `$PATH` that works seamlessly across **any runtime** (Node.js, Python, Go, Rust, Ruby, Bash, Docker, Claude Code, Codex, OpenClaw).
- When a remote process runs `op read`, `op inject`, or `op run --env-file=.env.tpl -- npm run dev`, `touchop` forwards only the read request over Tailscale (or an SSH reverse tunnel) to your Mac's Aqua GUI LaunchAgent.
- **1Password Desktop prompts for Touch ID on your Mac**, and only the requested secret returns to the remote process in memory.

> Unofficial community project. Not affiliated with or endorsed by 1Password or Tailscale.

---

## Architecture

```text
Remote VM / Fly Sprite / Container / Secondary Mac             Your Primary Mac (Aqua GUI Session)
┌───────────────────────────────────────────────────┐          ┌──────────────────────────────────────────────┐
│ Node / Python / Claude Code / Codex / Shell       │          │ touchop LaunchAgent (Tailscale IP:18765)     │
│   └─ calls `op read` / `op run` / `op inject`     │          │   1. Checks peer IP / CIDR + Tailscale whois │
│         └─ ~/.local/bin/op (touchop shim)         │──Tailscale──▶ 2. Checks 256-bit Bearer token + rate limit │
│              ├─ local `op run` + secret masking   │  or SSH  │   3. Enforces read-only + vault allowlist    │
│              ├─ multi-host URL failover           │  tunnel  │   4. Optional macOS confirm dialog           │
│              └─ native `op` fallback when         │          │   5. Runs `/opt/homebrew/bin/op` -> Touch ID │
│                 OP_SERVICE_ACCOUNT_TOKEN is set   │◀─────────│   6. Audit-logs command (never secret value) │
└───────────────────────────────────────────────────┘          └──────────────────────────────────────────────┘
```

---

## Key Features

- **Zero external dependencies**: Pure Python 3.9+ standard library (`pip`/`uv`/`pipx` installable or single-command `scripts/install.sh`).
- **Works across runtimes & platforms**: Drop-in `op` shim works anywhere a process calls `op` (Node, Python, Go, Rust, Makefiles, Fly.io Sprites, EC2, Docker containers, WSL, secondary Macs).
- **`op run` with secret masking**: Resolves `op://` references via your Mac, injects them strictly into child process memory on the remote machine, and redacts secret values from child stdout/stderr (`<concealed by touchop>`) unless `--no-masking` is passed.
- **Read-only by default**: Hard allowlist of read/query `op` subcommands (`read`, `item get/list`, `vault list/get`, `document get/list`, `inject`, `whoami`, `account list/get`, `--version`). Mutations (`item delete`, `item create`, `item edit`, `vault delete`, `run` on host, etc.) are rejected with `HTTP 403`.
- **Vault allowlists (`--allow-vault`)**: Restrict remote machines to specific vaults (for example `Dev` or `Agent Runtime Secrets`) so remote agents can never even request items from `Personal` or `Prod Admin`.
- **Optional per-request macOS dialog (`--require-confirm`)**: Because 1Password Desktop caches CLI biometric unlocks for ~10 minutes by default, `--require-confirm` adds an explicit native macOS dialog showing the requesting host and exact `op` command before every call.
- **Multi-host failover**: Pass multiple `--url` values on a client to automatically fail over if your primary Mac is asleep.
- **Seamless native fallback**: Setting `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_TOKEN`, `OP_SESSION_*`, or `TOUCHOP_DISABLE=1` automatically delegates straight to the machine's native `op` binary.

---

## Quickstart

### 1. Install `touchop` (on both host and client)

Using `uv` / `pipx` / `pip`:
```bash
uv tool install git+https://github.com/saran-007/touchop.git
# or: pip install git+https://github.com/saran-007/touchop.git
```

Or zero-dependency local install (no pip/venv needed):
```bash
git clone https://github.com/saran-007/touchop.git
cd touchop && ./scripts/install.sh
```

### 2. Initialize your biometric host (Mac or Linux Desktop)

Make sure **1Password Desktop** has **Settings > Developer > Integrate with 1Password CLI** enabled.

```bash
touchop init-host \
  --allow-ip 100.64.0.20 \
  --allow-vault "Dev" \
  --allow-vault "Agent Runtime Secrets" \
  --account yourteam.1password.com
```

This will:
- Auto-detect your Tailscale IPv4 address (or fall back to `127.0.0.1` for SSH tunnel mode).
- Generate a 256-bit bearer token at `~/.config/touchop/token` (`chmod 600`).
- Write `~/.config/touchop/host.json` (`chmod 600`).
- Install and start a **macOS Aqua LaunchAgent** (`dev.touchop.bridge`) or **Linux `systemd --user` service** so the bridge runs inside your GUI session and can trigger biometrics.

Want an explicit click confirmation on your Mac for every remote secret read? Add `--require-confirm`.

### 3. Initialize a remote client (Fly.io Sprite, Linux VM, Docker, or secondary Mac)

Copy `~/.config/touchop/token` securely from your host to the remote machine (for example via `scp` or stdin pipe), then run:

```bash
touchop init-client \
  --url http://<HOST_TAILSCALE_IP>:18765 \
  --token-file /path/to/copied/token
```

Add more clients anytime from your host:
```bash
touchop allow-ip 100.64.0.30
touchop doctor
```

---

## Usage on Remote Machines

```bash
# Read a single secret (triggers Touch ID on your Mac)
op read "op://Dev/Postgres/password"

# Run a Node or Python app with secrets injected in memory only (masked in logs)
op run --env-file=.env.tpl -- npm run dev
op run --env-file=.env.tpl -- uv run python app.py

# Inject secrets into a local config file on the remote machine
op inject -i config.tpl.yml -o config.yml

# Bypass the bridge when using a headless Service Account in CI or unattended runs
OP_SERVICE_ACCOUNT_TOKEN=ops_... op read "op://Dev/Postgres/password"
```

---

## Transport Options

### Tailscale (Recommended)
`touchop init-host` automatically binds strictly to your Tailscale IP (`100.x.y.z:18765`). Traffic is WireGuard-encrypted end-to-end by Tailscale, never exposed to LAN or public Wi-Fi. You can additionally pin allowed Tailscale node names via `--allow-node <node-name>` (checked with `tailscale whois`).

### SSH Reverse Tunnel (No Tailscale required)
Bind the host strictly to localhost:
```bash
touchop init-host --bind 127.0.0.1 --allow-ip 127.0.0.1
```
Forward port `18765` when connecting via SSH:
```bash
ssh -R 127.0.0.1:18765:127.0.0.1:18765 user@remote-host
```
Initialize the client with `--url http://127.0.0.1:18765`.

### Multi-Host Failover
Pass `--url` multiple times during `init-client` (or list one URL per line in `~/.config/touchop/urls`):
```bash
touchop init-client \
  --url http://100.64.0.10:18765 \
  --url http://100.64.0.11:18765 \
  --token-file /path/to/token
```
If the primary host is asleep or unreachable, `touchop` fails over automatically to the next URL. Explicit policy/auth errors (`401`/`403`) do not fail over.

---

## Security & Threat Model

See [SECURITY.md](SECURITY.md) for the full threat model, hardening controls, audit log format, and what `touchop` does and does not protect against.

---

## Development & Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)
