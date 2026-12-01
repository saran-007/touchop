"""Configuration, path detection, and secure file I/O for touchop."""

from __future__ import annotations

import json
import os
import pathlib
import platform
import secrets
import shutil
import subprocess
from typing import Any

DEFAULT_PORT = 18765
DEFAULT_TIMEOUT_SECONDS = 120
DEFAULT_MAX_PAYLOAD_BYTES = 2 * 1024 * 1024
DEFAULT_RATE_LIMIT_PER_MIN = 60

LAUNCHD_LABEL = "dev.touchop.bridge"
SYSTEMD_SERVICE_NAME = "touchop-bridge.service"


def config_dir() -> pathlib.Path:
    override = os.environ.get("TOUCHOP_CONFIG_DIR")
    if override:
        return pathlib.Path(override).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return pathlib.Path(xdg).expanduser() / "touchop"
    return pathlib.Path.home() / ".config" / "touchop"


def host_config_path() -> pathlib.Path:
    return config_dir() / "host.json"


def token_path() -> pathlib.Path:
    return config_dir() / "token"


def client_urls_path() -> pathlib.Path:
    return config_dir() / "urls"


def default_log_path() -> pathlib.Path:
    if platform.system() == "Darwin":
        return pathlib.Path.home() / "Library" / "Logs" / "touchop-bridge.log"
    state_home = os.environ.get("XDG_STATE_HOME")
    if state_home:
        return pathlib.Path(state_home).expanduser() / "touchop" / "bridge.log"
    return pathlib.Path.home() / ".local" / "state" / "touchop" / "bridge.log"


def write_secret_file(path: pathlib.Path, content: str) -> None:
    """Create parent dir (0700) and write file strictly with mode 0600."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(path), flags, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def ensure_token(path: pathlib.Path | None = None, force: bool = False) -> str:
    p = path or token_path()
    if p.exists() and not force:
        existing = p.read_text(encoding="utf-8").strip()
        if existing:
            return existing
    tok = secrets.token_hex(32)
    write_secret_file(p, tok + "\n")
    return tok


def detect_op_binary(exclude: pathlib.Path | None = None) -> str | None:
    """Locate the real native 1Password CLI binary, avoiding our own shim."""
    candidates = [
        "/opt/homebrew/bin/op",
        "/usr/local/bin/op",
        "/usr/bin/op",
        "/bin/op",
    ]
    found = shutil.which("op")
    if found:
        candidates.insert(0, found)

    excluded_resolved = exclude.resolve() if exclude and exclude.exists() else None
    for cand in candidates:
        p = pathlib.Path(cand)
        if not (p.exists() and os.access(str(p), os.X_OK)):
            continue
        try:
            resolved = p.resolve()
        except OSError:
            resolved = p
        if excluded_resolved and resolved == excluded_resolved:
            continue
        # Avoid selecting a touchop shim script as the real binary
        try:
            head = p.read_bytes()[:256]
            if b"TOUCHOP_SHIM_MARKER" in head:
                continue
        except OSError:
            continue
        return str(p)
    return None


def detect_tailscale_binary() -> str | None:
    for cand in [
        shutil.which("tailscale"),
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        "/opt/homebrew/bin/tailscale",
        "/usr/local/bin/tailscale",
        "/usr/bin/tailscale",
    ]:
        if cand and os.path.exists(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def detect_tailscale_ipv4() -> str | None:
    ts = detect_tailscale_binary()
    if not ts:
        return None
    try:
        proc = subprocess.run([ts, "ip", "-4"], capture_output=True, text=True, timeout=5)
        if proc.returncode == 0:
            lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            if lines:
                return lines[0]
    except Exception:
        return None
    return None


def default_host_config() -> dict[str, Any]:
    return {
        "bind_host": "127.0.0.1",
        "port": DEFAULT_PORT,
        "allowed_ips": ["127.0.0.1"],
        "allowed_tailscale_nodes": [],
        "allowed_vaults": [],
        "default_account": "",
        "require_confirm": False,
        "confirm_timeout_seconds": 30,
        "timeout_seconds": DEFAULT_TIMEOUT_SECONDS,
        "max_payload_bytes": DEFAULT_MAX_PAYLOAD_BYTES,
        "rate_limit_per_minute": DEFAULT_RATE_LIMIT_PER_MIN,
        "op_bin": detect_op_binary() or "/opt/homebrew/bin/op",
        "log_path": str(default_log_path()),
    }


def load_host_config(path: pathlib.Path | None = None) -> dict[str, Any]:
    cfg = default_host_config()
    p = path or host_config_path()
    if p.exists():
        loaded = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            cfg.update(loaded)
    return cfg


def save_host_config(cfg: dict[str, Any], path: pathlib.Path | None = None) -> pathlib.Path:
    p = path or host_config_path()
    write_secret_file(p, json.dumps(cfg, indent=2) + "\n")
    return p
