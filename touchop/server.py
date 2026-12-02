"""Hardened HTTP bridge server for touchop (runs on the biometric host)."""

from __future__ import annotations

import base64
import collections
import datetime
import hmac
import http.server
import json
import os
import pathlib
import platform
import socketserver
import subprocess
import threading
import time
from typing import Any

from . import __version__
from .config import detect_tailscale_binary, host_config_path, load_host_config, token_path
from .policy import is_ip_allowed, validate_request


class SlidingWindowLimiter:
    """Thread-safe per-peer sliding-window rate limiter."""

    def __init__(self, max_per_minute: int = 60) -> None:
        self.max_per_minute = max_per_minute
        self._lock = threading.Lock()
        self._hits: dict[str, collections.deque[float]] = collections.defaultdict(collections.deque)

    def allow(self, peer: str) -> bool:
        if self.max_per_minute <= 0:
            return True
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            q = self._hits[peer]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_per_minute:
                return False
            q.append(now)
            return True


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _lookup_tailscale_node(peer_ip: str) -> str | None:
    ts = detect_tailscale_binary()
    if not ts:
        return None
    try:
        proc = subprocess.run([ts, "whois", "--json", peer_ip], capture_output=True, text=True, timeout=5)
        if proc.returncode != 0:
            return None
        data = json.loads(proc.stdout)
        node = data.get("Node", {})
        name = node.get("ComputedName") or node.get("Hostinfo", {}).get("Hostname") or node.get("Name")
        return str(name).rstrip(".") if name else None
    except Exception:
        return None


def _prompt_macos_confirm(peer_label: str, args: list[str], timeout_seconds: int) -> bool:
    """Optional native macOS dialog for explicit per-request human approval."""
    if platform.system() != "Darwin":
        return True
    cmd_preview = "op " + " ".join(args)
    if len(cmd_preview) > 160:
        cmd_preview = cmd_preview[:157] + "..."
    # Escape backslashes and quotes for AppleScript string literal.
    safe_peer = peer_label.replace("\\", "\\\\").replace('"', '\\"')
    safe_cmd = cmd_preview.replace("\\", "\\\\").replace('"', '\\"')
    icns = pathlib.Path.home() / "Applications" / "touchop.app" / "Contents" / "Resources" / "AppIcon.icns"
    icon_clause = f'with icon POSIX file "{icns}" ' if icns.exists() else ""
    script = (
        f'display dialog "Remote host {safe_peer} requested:\\n\\n{safe_cmd}" '
        f'with title "touchop Approval" '
        f'{icon_clause}'
        f'buttons {{"Deny", "Allow"}} default button "Allow" '
        f"giving up after {int(timeout_seconds)}"
    )
    try:
        proc = subprocess.run(["/usr/bin/osascript", "-e", script], capture_output=True, text=True, timeout=timeout_seconds + 5)
        if proc.returncode != 0:
            return False
        return "button returned:Allow" in proc.stdout and "gave up:true" not in proc.stdout
    except Exception:
        return False


class TouchopServer:
    """Encapsulates bridge state so it can run standalone or inside tests."""

    def __init__(
        self,
        cfg_path: pathlib.Path | None = None,
        tok_path: pathlib.Path | None = None,
    ) -> None:
        self.cfg_path = cfg_path or host_config_path()
        self.tok_path = tok_path or token_path()
        self._log_lock = threading.Lock()
        initial_cfg = self.get_config()
        # Pin op_bin at startup so runtime config edits cannot redirect execution.
        self.pinned_op_bin = str(initial_cfg.get("op_bin") or "/opt/homebrew/bin/op")
        self.limiter = SlidingWindowLimiter(int(initial_cfg.get("rate_limit_per_minute", 60)))

    def get_config(self) -> dict[str, Any]:
        return load_host_config(self.cfg_path)

    def get_token(self) -> str:
        return self.tok_path.read_text(encoding="utf-8").strip()

    def log_event(self, peer: str, status: int, detail: str) -> None:
        cfg = self.get_config()
        log_file = pathlib.Path(cfg["log_path"]).expanduser()
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        line = f"{ts} peer={peer} status={status} {detail}\n"
        with self._log_lock:
            log_file.parent.mkdir(parents=True, exist_ok=True)
            with log_file.open("a", encoding="utf-8") as f:
                f.write(line)

    def make_handler(self):
        bridge = self

        class Handler(http.server.BaseHTTPRequestHandler):
            server_version = f"touchop/{__version__}"

            def log_message(self, format, *args):
                return

            def _send_json(self, status: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _authenticate(self) -> tuple[bool, str, str | None, dict[str, Any]]:
                peer = self.client_address[0]
                cfg = bridge.get_config()

                if not is_ip_allowed(peer, cfg.get("allowed_ips", [])):
                    bridge.log_event(peer, 403, "reason=ip_not_allowed")
                    self._send_json(403, {"error": "peer IP not allowed"})
                    return False, peer, None, cfg

                allowed_nodes = [n.strip().lower().rstrip(".") for n in cfg.get("allowed_tailscale_nodes", []) if n.strip()]
                ts_node: str | None = None
                if allowed_nodes and peer not in {"127.0.0.1", "::1"}:
                    ts_node = _lookup_tailscale_node(peer)
                    if not ts_node or ts_node.lower() not in allowed_nodes:
                        bridge.log_event(peer, 403, f"reason=tailscale_node_not_allowed node={ts_node}")
                        self._send_json(403, {"error": "Tailscale node not allowed"})
                        return False, peer, ts_node, cfg

                auth = self.headers.get("Authorization", "")
                try:
                    expected = f"Bearer {bridge.get_token()}"
                except OSError:
                    bridge.log_event(peer, 500, "reason=token_unreadable")
                    self._send_json(500, {"error": "host token unavailable"})
                    return False, peer, ts_node, cfg

                if not hmac.compare_digest(auth, expected):
                    bridge.log_event(peer, 401, "reason=invalid_token")
                    self._send_json(401, {"error": "unauthorized"})
                    return False, peer, ts_node, cfg

                if not bridge.limiter.allow(peer):
                    bridge.log_event(peer, 429, "reason=rate_limited")
                    self._send_json(429, {"error": "rate limit exceeded"})
                    return False, peer, ts_node, cfg

                return True, peer, ts_node, cfg

            def do_GET(self):
                ok, _, _, cfg = self._authenticate()
                if not ok:
                    return
                if self.path == "/health":
                    self._send_json(
                        200,
                        {
                            "status": "ok",
                            "version": __version__,
                            "op_bin": cfg.get("op_bin"),
                            "vault_policy_active": bool(cfg.get("allowed_vaults")),
                            "require_confirm": bool(cfg.get("require_confirm")),
                        },
                    )
                    return
                self._send_json(404, {"error": "not found"})

            def do_POST(self):
                ok, peer, ts_node, cfg = self._authenticate()
                if not ok:
                    return
                if self.path != "/op":
                    self._send_json(404, {"error": "not found"})
                    return

                max_bytes = int(cfg.get("max_payload_bytes", 2 * 1024 * 1024))
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(400, {"error": "invalid Content-Length"})
                    return
                if length <= 0 or length > max_bytes:
                    self._send_json(413, {"error": "payload empty or too large"})
                    return

                try:
                    body = json.loads(self.rfile.read(length).decode("utf-8"))
                except Exception as exc:
                    self._send_json(400, {"error": f"invalid JSON: {exc}"})
                    return

                args = body.get("args", [])
                stdin_b64 = body.get("stdin_b64", "")
                try:
                    stdin_bytes = base64.b64decode(stdin_b64) if stdin_b64 else b""
                except Exception:
                    self._send_json(400, {"error": "invalid base64 stdin"})
                    return

                allowed, reason, canonical_args = validate_request(
                    args=args,
                    stdin_bytes=stdin_bytes,
                    allowed_vaults=cfg.get("allowed_vaults", []),
                )
                if not allowed:
                    bridge.log_event(peer, 403, f"reason={reason} args={json.dumps(args)}")
                    self._send_json(403, {"error": reason})
                    return

                # Optional per-request macOS GUI confirmation (skipped for --version).
                if cfg.get("require_confirm") and canonical_args != ["--version"]:
                    peer_label = f"{ts_node} ({peer})" if ts_node else peer
                    if not _prompt_macos_confirm(peer_label, canonical_args, int(cfg.get("confirm_timeout_seconds", 30))):
                        bridge.log_event(peer, 403, f"reason=user_denied args={json.dumps(canonical_args)}")
                        self._send_json(403, {"error": "request denied or timed out at host approval prompt"})
                        return

                # Execute ONLY the canonical argv reconstructed by the policy engine,
                # with the startup-pinned op binary and neutral working directory.
                op_bin = bridge.pinned_op_bin
                exec_argv = [op_bin, *canonical_args]
                if platform.system() == "Darwin":
                    bundle_exe = pathlib.Path.home() / "Applications" / "touchop.app" / "Contents" / "MacOS" / "touchop"
                    if bundle_exe.exists() and os.access(str(bundle_exe), os.X_OK):
                        exec_argv = [str(bundle_exe), op_bin, *canonical_args]
                clean_env = {
                    "HOME": str(pathlib.Path.home()),
                    "USER": os.environ.get("USER", ""),
                    "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
                    "OP_BIOMETRIC_UNLOCK_ENABLED": "true",
                }
                has_account_flag = any(a.startswith("--account=") for a in canonical_args)
                if not has_account_flag and cfg.get("default_account"):
                    clean_env["OP_ACCOUNT"] = str(cfg["default_account"])

                try:
                    proc = subprocess.run(
                        exec_argv,
                        input=stdin_bytes,
                        capture_output=True,
                        timeout=int(cfg.get("timeout_seconds", 120)),
                        env=clean_env,
                        cwd="/",
                    )
                except subprocess.TimeoutExpired:
                    bridge.log_event(peer, 504, f"reason=timeout args={json.dumps(canonical_args)}")
                    self._send_json(504, {"error": "1Password request timed out waiting for biometric approval"})
                    return
                except Exception as exc:
                    bridge.log_event(peer, 500, f"reason=exec_error err={exc}")
                    self._send_json(500, {"error": str(exc)})
                    return

                # Audit log only metadata and canonical command arguments (never stdout/stdin secrets).
                bridge.log_event(peer, 200, f"rc={proc.returncode} args={json.dumps(canonical_args)}")
                self._send_json(
                    200,
                    {
                        "returncode": proc.returncode,
                        "stdout_b64": base64.b64encode(proc.stdout).decode("ascii"),
                        "stderr_b64": base64.b64encode(proc.stderr).decode("ascii"),
                    },
                )

        return Handler

    def create_http_server(self, host: str | None = None, port: int | None = None) -> ThreadingHTTPServer:
        cfg = self.get_config()
        bind_host = host if host is not None else str(cfg["bind_host"])
        bind_port = int(port if port is not None else cfg["port"])
        return ThreadingHTTPServer((bind_host, bind_port), self.make_handler())

    def serve_forever(self, retry_bind: bool = True) -> None:
        cfg = self.get_config()
        bind_host = str(cfg["bind_host"])
        bind_port = int(cfg["port"])
        while True:
            try:
                httpd = self.create_http_server(bind_host, bind_port)
                break
            except OSError as exc:
                self.log_event("local", 0, f"bind_retry host={bind_host} port={bind_port} err={exc}")
                if not retry_bind:
                    raise
                time.sleep(3)

        self.log_event(
            "local",
            0,
            f"started host={bind_host} port={bind_port} allowed_ips={cfg.get('allowed_ips')} vault_policy={bool(cfg.get('allowed_vaults'))}",
        )
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
