"""Unified CLI for touchop: init-host, init-client, serve, allow/revoke, doctor, uninstall."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import urllib.request

from . import __version__
from .config import (
    DEFAULT_PORT,
    LAUNCHD_LABEL,
    SYSTEMD_SERVICE_NAME,
    client_urls_path,
    config_dir,
    detect_op_binary,
    detect_tailscale_ipv4,
    ensure_token,
    host_config_path,
    load_host_config,
    save_host_config,
    token_path,
    write_secret_file,
)
from .macos_app import app_bundle_path, build_macos_app_bundle
from .server import TouchopServer


def _launchd_plist_path() -> pathlib.Path:
    return pathlib.Path.home() / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"


def _systemd_unit_path() -> pathlib.Path:
    return pathlib.Path.home() / ".config" / "systemd" / "user" / SYSTEMD_SERVICE_NAME


def _install_host_service() -> str:
    py_exe = sys.executable
    pkg_parent = str(pathlib.Path(__file__).resolve().parent.parent)
    if platform.system() == "Darwin":
        plist_path = _launchd_plist_path()
        log_dir = pathlib.Path.home() / "Library" / "Logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        bundle_exe = build_macos_app_bundle()
        if bundle_exe:
            prog_args = [str(bundle_exe), py_exe, "-m", "touchop.cli", "serve"]
        else:
            prog_args = [py_exe, "-m", "touchop.cli", "serve"]
        args_xml = "\n".join(f"        <string>{a}</string>" for a in prog_args)
        plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{args_xml}
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PYTHONPATH</key>
        <string>{pkg_parent}</string>
    </dict>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>StandardOutPath</key>
    <string>{log_dir / "touchop-bridge.stdout.log"}</string>
    <key>StandardErrorPath</key>
    <string>{log_dir / "touchop-bridge.stderr.log"}</string>
</dict>
</plist>
"""
        plist_path.parent.mkdir(parents=True, exist_ok=True)
        plist_path.write_text(plist, encoding="utf-8")
        uid = os.getuid()
        subprocess.run(["launchctl", "bootout", f"gui/{uid}/{LAUNCHD_LABEL}"], capture_output=True)
        res = subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", str(plist_path)], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"launchctl bootstrap failed: {res.stderr.strip()}")
        bundle_note = f", app bundle {app_bundle_path()}" if bundle_exe else ""
        return f"macOS Aqua LaunchAgent loaded ({plist_path}{bundle_note})"

    if platform.system() == "Linux":
        unit_path = _systemd_unit_path()
        unit = f"""[Unit]
Description=touchop biometric 1Password CLI bridge
After=network-online.target

[Service]
Type=simple
Environment=PYTHONPATH={pkg_parent}
ExecStart={py_exe} -m touchop.cli serve
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
"""
        unit_path.parent.mkdir(parents=True, exist_ok=True)
        unit_path.write_text(unit, encoding="utf-8")
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
        subprocess.run(["systemctl", "--user", "enable", "--now", SYSTEMD_SERVICE_NAME], check=False)
        return f"Linux systemd user service installed ({unit_path})"

    return "auto-service not supported on this OS; run `touchop serve` manually"


def _reload_host_service() -> None:
    if platform.system() == "Darwin" and _launchd_plist_path().exists():
        uid = os.getuid()
        subprocess.run(["launchctl", "kickstart", "-k", f"gui/{uid}/{LAUNCHD_LABEL}"], capture_output=True)
    elif platform.system() == "Linux" and _systemd_unit_path().exists():
        subprocess.run(["systemctl", "--user", "restart", SYSTEMD_SERVICE_NAME], capture_output=True)


def cmd_init_host(args: argparse.Namespace) -> int:
    cfg = load_host_config()

    bind_host = args.bind
    if not bind_host:
        ts_ip = detect_tailscale_ipv4()
        bind_host = ts_ip or "127.0.0.1"

    cfg["bind_host"] = bind_host
    cfg["port"] = args.port

    allowed_ips = list(cfg.get("allowed_ips", []))
    for ip in ["127.0.0.1", bind_host, *(args.allow_ip or [])]:
        if ip and ip not in allowed_ips:
            allowed_ips.append(ip)
    cfg["allowed_ips"] = allowed_ips

    if args.allow_node:
        nodes = list(cfg.get("allowed_tailscale_nodes", []))
        for n in args.allow_node:
            if n not in nodes:
                nodes.append(n)
        cfg["allowed_tailscale_nodes"] = nodes

    if args.allow_vault:
        vaults = list(cfg.get("allowed_vaults", []))
        for v in args.allow_vault:
            if v not in vaults:
                vaults.append(v)
        cfg["allowed_vaults"] = vaults

    if args.account is not None:
        cfg["default_account"] = args.account

    if args.require_confirm:
        cfg["require_confirm"] = True

    op_bin = args.op_bin or detect_op_binary()
    if not op_bin:
        sys.stderr.write("error: 1Password CLI (`op`) not found. Install it first (e.g. `brew install 1password-cli`).\n")
        return 1
    cfg["op_bin"] = op_bin

    tok = ensure_token(force=args.rotate_token)
    cfg_file = save_host_config(cfg)

    print(f"Configured touchop host:")
    print(f"  Config:         {cfg_file}")
    print(f"  Token:          {token_path()} (mode 0600)")
    print(f"  Bind:           http://{cfg['bind_host']}:{cfg['port']}")
    print(f"  op binary:      {cfg['op_bin']}")
    print(f"  Allowed IPs:    {', '.join(cfg['allowed_ips'])}")
    if cfg["allowed_vaults"]:
        print(f"  Allowed vaults: {', '.join(cfg['allowed_vaults'])}")
    if cfg["require_confirm"]:
        print(f"  Host confirm:   enabled (per-request dialog)")

    if not args.no_service:
        status = _install_host_service()
        print(f"  Service:        {status}")

    print("\nNext steps on each remote client:")
    print(f"  1. Add the client's Tailscale IP here:  touchop allow-ip <CLIENT_TAILSCALE_IP>")
    print(f"  2. Copy {token_path()} securely to the client and run:")
    print(f"     touchop init-client --url http://{cfg['bind_host']}:{cfg['port']} --token-file /path/to/token")
    if args.show_token:
        print(f"\nBearer token (--show-token requested):\n  {tok}")
    return 0


def cmd_init_client(args: argparse.Namespace) -> int:
    urls = [u.strip().rstrip("/") for u in args.url if u.strip()]
    if not urls:
        sys.stderr.write("error: at least one --url is required.\n")
        return 1

    if args.token_stdin:
        tok = sys.stdin.read().strip()
    elif args.token_file:
        tok = pathlib.Path(args.token_file).expanduser().read_text(encoding="utf-8").strip()
    else:
        sys.stderr.write("error: pass --token-file <path> or --token-stdin (avoid passing secrets on CLI argv).\n")
        return 1

    if not tok:
        sys.stderr.write("error: bridge token is empty.\n")
        return 1

    write_secret_file(token_path(), tok + "\n")
    write_secret_file(client_urls_path(), "\n".join(urls) + "\n")

    bin_dir = pathlib.Path(args.bin_dir).expanduser()
    bin_dir.mkdir(parents=True, exist_ok=True)
    shim_path = bin_dir / "op"

    # Generate an executable shim that invokes touchop.shim with this exact Python interpreter.
    py_exe = sys.executable
    pkg_parent = str(pathlib.Path(__file__).resolve().parent.parent)
    shim_code = f"""#!{py_exe}
# TOUCHOP_SHIM_MARKER
import sys
sys.path.insert(0, {pkg_parent!r})
from touchop.shim import main
raise SystemExit(main())
"""
    shim_path.write_text(shim_code, encoding="utf-8")
    os.chmod(shim_path, 0o755)

    print("Configured touchop client:")
    print(f"  Shim installed: {shim_path}")
    print(f"  Bridge URLs:    {', '.join(urls)}")
    print(f"  Token file:     {token_path()} (mode 0600)")

    which_op = shutil.which("op")
    if which_op and pathlib.Path(which_op).resolve() != shim_path.resolve():
        print(
            f"\nWARNING: `which op` currently resolves to {which_op} instead of {shim_path}.\n"
            f'Add `export PATH="{bin_dir}:$PATH"` near the end of your shell profile (~/.zshrc or ~/.bashrc).'
        )
    elif not which_op:
        print(f'\nAdd `export PATH="{bin_dir}:$PATH"` to your shell profile so `op` resolves to {shim_path}.')

    ts_ip = detect_tailscale_ipv4()
    if ts_ip:
        print(f"\nOn your biometric host, ensure this client's Tailscale IP is allowlisted:")
        print(f"  touchop allow-ip {ts_ip}")
    return 0


def cmd_serve(_args: argparse.Namespace) -> int:
    server = TouchopServer()
    server.serve_forever(retry_bind=True)
    return 0


def cmd_modify_list(field: str, value: str, add: bool) -> int:
    cfg = load_host_config()
    items = list(cfg.get(field, []))
    if add:
        if value not in items:
            items.append(value)
    else:
        items = [x for x in items if x != value]
    cfg[field] = items
    save_host_config(cfg)
    _reload_host_service()
    action = "Added" if add else "Removed"
    print(f"{action} {value!r} ({field}={items})")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    ok = True
    ts_ip = detect_tailscale_ipv4()
    native_op = detect_op_binary()
    path_op = shutil.which("op")

    report: dict[str, object] = {
        "version": __version__,
        "os": platform.system(),
        "python": platform.python_version(),
        "config_dir": str(config_dir()),
        "tailscale_ipv4": ts_ip,
        "native_op": native_op,
        "path_op": path_op,
        "host": None,
        "client": None,
        "ok": True,
    }

    if host_config_path().exists():
        cfg = load_host_config()
        host_info: dict[str, object] = {
            "config": str(host_config_path()),
            "bind": f"http://{cfg['bind_host']}:{cfg['port']}",
            "allowed_ips": cfg.get("allowed_ips", []),
            "allowed_vaults": cfg.get("allowed_vaults", []),
            "health": None,
        }
        if token_path().exists():
            tok = token_path().read_text(encoding="utf-8").strip()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            url = f"http://{cfg['bind_host']}:{cfg['port']}/health"
            try:
                req = urllib.request.Request(url, headers={"Authorization": f"Bearer {tok}"})
                with opener.open(req, timeout=5) as r:
                    host_info["health"] = {"ok": True, "response": json.loads(r.read().decode())}
            except Exception as exc:
                host_info["health"] = {"ok": False, "error": str(exc)}
                ok = False
        report["host"] = host_info

    if client_urls_path().exists():
        urls = [ln.strip() for ln in client_urls_path().read_text(encoding="utf-8").splitlines() if ln.strip()]
        checks: list[dict[str, object]] = []
        if token_path().exists():
            tok = token_path().read_text(encoding="utf-8").strip()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            for u in urls:
                try:
                    req = urllib.request.Request(f"{u.rstrip('/')}/health", headers={"Authorization": f"Bearer {tok}"})
                    with opener.open(req, timeout=5) as r:
                        checks.append({"url": u, "ok": True, "response": json.loads(r.read().decode())})
                except Exception as exc:
                    checks.append({"url": u, "ok": False, "error": str(exc)})
                    ok = False
        report["client"] = {"urls": urls, "checks": checks}

    report["ok"] = ok

    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return 0 if ok else 1

    print(f"touchop v{__version__} ({platform.system()} / Python {platform.python_version()})")
    print(f"Config dir: {config_dir()}")
    print(f"Tailscale IPv4: {ts_ip or 'not detected'}")
    print(f"Native op binary: {native_op or 'not found'}")
    print(f"PATH `op`: {path_op or 'not found'}")

    if isinstance(report["host"], dict):
        h = report["host"]
        print(f"\n[Host] config: {h['config']}")
        print(f"  Bind: {h['bind']}")
        print(f"  Allowed IPs: {h['allowed_ips']}")
        print(f"  Allowed vaults: {h['allowed_vaults'] or '(all)'}")
        if isinstance(h.get("health"), dict):
            hh = h["health"]
            if hh.get("ok"):
                print(f"  Health check ({h['bind']}/health): OK {json.dumps(hh['response'])}")
            else:
                print(f"  Health check ({h['bind']}/health): FAILED ({hh.get('error')})")

    if isinstance(report["client"], dict):
        c = report["client"]
        print(f"\n[Client] urls: {c['urls']}")
        for chk in c["checks"]:
            if chk.get("ok"):
                print(f"  Bridge {chk['url']}: OK {json.dumps(chk['response'])}")
            else:
                print(f"  Bridge {chk['url']}: UNREACHABLE ({chk.get('error')})")

    return 0 if ok else 1


def cmd_uninstall(args: argparse.Namespace) -> int:
    if args.mode in {"host", "all"}:
        if platform.system() == "Darwin":
            plist = _launchd_plist_path()
            uid = os.getuid()
            subprocess.run(["launchctl", "bootout", f"gui/{uid}/{LAUNCHD_LABEL}"], capture_output=True)
            if plist.exists():
                plist.unlink()
                print(f"Removed {plist}")
            bundle = app_bundle_path()
            if bundle.exists():
                shutil.rmtree(bundle)
                print(f"Removed {bundle}")
        elif platform.system() == "Linux":
            unit = _systemd_unit_path()
            subprocess.run(["systemctl", "--user", "disable", "--now", SYSTEMD_SERVICE_NAME], capture_output=True)
            if unit.exists():
                unit.unlink()
                print(f"Removed {unit}")
        if host_config_path().exists():
            host_config_path().unlink()
            print(f"Removed {host_config_path()}")

    if args.mode in {"client", "all"}:
        shim = pathlib.Path(args.bin_dir).expanduser() / "op"
        if shim.exists() and b"TOUCHOP_SHIM_MARKER" in shim.read_bytes()[:256]:
            shim.unlink()
            print(f"Removed shim {shim}")
        if client_urls_path().exists():
            client_urls_path().unlink()
            print(f"Removed {client_urls_path()}")

    if args.mode == "all" and token_path().exists():
        token_path().unlink()
        print(f"Removed {token_path()}")

    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="touchop",
        description="Touch ID-gated 1Password CLI bridge for remote machines and AI agents.",
    )
    p.add_argument("-V", "--version", action="version", version=f"touchop {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    ih = sub.add_parser("init-host", help="Initialize biometric host bridge and install LaunchAgent/systemd service")
    ih.add_argument("--bind", help="IP to bind (default: auto-detected Tailscale IPv4, else 127.0.0.1)")
    ih.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"TCP port (default: {DEFAULT_PORT})")
    ih.add_argument("--allow-ip", action="append", help="Client IP or CIDR to allow (repeatable)")
    ih.add_argument("--allow-node", action="append", help="Allowed Tailscale node name via tailscale whois (repeatable)")
    ih.add_argument("--allow-vault", action="append", help="Restrict remote access to specific 1Password vault(s) (repeatable)")
    ih.add_argument("--account", help="Default 1Password account shorthand/URL (e.g. myteam.1password.com)")
    ih.add_argument("--op-bin", help="Explicit path to native 1Password CLI binary")
    ih.add_argument("--require-confirm", action="store_true", help="Prompt a native macOS dialog for every request")
    ih.add_argument("--rotate-token", action="store_true", help="Generate a fresh bearer token")
    ih.add_argument("--show-token", action="store_true", help="Print the bearer token once to stdout")
    ih.add_argument("--no-service", action="store_true", help="Skip installing LaunchAgent / systemd service")
    ih.set_defaults(func=cmd_init_host)

    ic = sub.add_parser("init-client", help="Install the drop-in `op` shim on a remote VM, container, or secondary Mac")
    ic.add_argument("--url", action="append", required=True, help="Host bridge URL (repeatable for failover)")
    ic.add_argument("--token-file", help="Path to shared bearer token file")
    ic.add_argument("--token-stdin", action="store_true", help="Read shared bearer token from stdin")
    ic.add_argument("--bin-dir", default="~/.local/bin", help="Directory for the `op` shim (default: ~/.local/bin)")
    ic.set_defaults(func=cmd_init_client)

    sv = sub.add_parser("serve", help="Run the biometric host bridge in the foreground")
    sv.set_defaults(func=cmd_serve)

    aip = sub.add_parser("allow-ip", help="Allow a client IP or CIDR on the host bridge")
    aip.add_argument("ip", help="IP address or CIDR (e.g. 100.64.0.20)")
    aip.set_defaults(func=lambda a: cmd_modify_list("allowed_ips", a.ip, True))

    rip = sub.add_parser("revoke-ip", help="Remove a client IP or CIDR from the host bridge")
    rip.add_argument("ip", help="IP address or CIDR")
    rip.set_defaults(func=lambda a: cmd_modify_list("allowed_ips", a.ip, False))

    av = sub.add_parser("allow-vault", help="Restrict host bridge to include this vault name")
    av.add_argument("vault", help="1Password vault name")
    av.set_defaults(func=lambda a: cmd_modify_list("allowed_vaults", a.vault, True))

    rv = sub.add_parser("revoke-vault", help="Remove a vault from allowed_vaults")
    rv.add_argument("vault", help="1Password vault name")
    rv.set_defaults(func=lambda a: cmd_modify_list("allowed_vaults", a.vault, False))

    dr = sub.add_parser("doctor", help="Check host/client configuration, PATH order, and bridge health")
    dr.add_argument("--json", action="store_true", help="Output structured JSON for scripts and AI agents")
    dr.set_defaults(func=cmd_doctor)

    un = sub.add_parser("uninstall", help="Uninstall LaunchAgent/systemd service and/or client op shim")
    un.add_argument("--mode", choices=["host", "client", "all"], default="all")
    un.add_argument("--bin-dir", default="~/.local/bin")
    un.set_defaults(func=cmd_uninstall)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
