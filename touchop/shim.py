"""Drop-in 1Password CLI (op) shim for remote machines and agents.

TOUCHOP_SHIM_MARKER
"""

from __future__ import annotations

import base64
import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import threading
import urllib.error
import urllib.request

from .config import client_urls_path, detect_op_binary, token_path

OP_REF_RE = re.compile(r"op://[^\s'\"`]+")
CONCEALED_MARKER = b"<concealed by touchop>"


def should_use_native_op() -> bool:
    """Bypass the bridge when headless/native 1Password auth is explicitly configured."""
    if os.environ.get("TOUCHOP_DISABLE") == "1" or os.environ.get("OP_BRIDGE_DISABLE") == "1":
        return True
    if os.environ.get("OP_SERVICE_ACCOUNT_TOKEN"):
        return True
    if os.environ.get("OP_CONNECT_TOKEN"):
        return True
    if any(k.startswith("OP_SESSION_") and v for k, v in os.environ.items()):
        return True
    return False


def load_bridge_urls() -> list[str]:
    env_val = os.environ.get("TOUCHOP_URLS") or os.environ.get("TOUCHOP_URL") or os.environ.get("OP_BRIDGE_URL")
    raw_items: list[str] = []
    if env_val:
        raw_items = re.split(r"[\s,]+", env_val.strip())
    else:
        p = client_urls_path()
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    raw_items.append(line)
    urls = [u.rstrip("/") for u in raw_items if u.strip()]
    return urls


def load_bridge_token() -> str:
    env_tok = os.environ.get("TOUCHOP_TOKEN")
    if env_tok:
        return env_tok.strip()
    return token_path().read_text(encoding="utf-8").strip()


def call_bridge(args: list[str], stdin_bytes: bytes = b"") -> tuple[int, bytes, bytes]:
    urls = load_bridge_urls()
    if not urls:
        return (
            1,
            b"",
            b"touchop: no bridge URL configured. Run `touchop init-client --url <URL>` or set TOUCHOP_URL.\n",
        )
    try:
        tok = load_bridge_token()
    except OSError as exc:
        return (
            1,
            b"",
            f"touchop: cannot read bridge token at {token_path()} ({exc}).\n".encode("utf-8"),
        )

    payload = json.dumps(
        {
            "args": args,
            "stdin_b64": base64.b64encode(stdin_bytes).decode("ascii") if stdin_bytes else "",
        }
    ).encode("utf-8")

    # Never route private Tailscale/localhost bridge traffic through HTTP_PROXY.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    network_errors: list[str] = []

    for base_url in urls:
        req = urllib.request.Request(
            f"{base_url}/op",
            data=payload,
            headers={
                "Authorization": f"Bearer {tok}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with opener.open(req, timeout=130) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return (
                    int(data["returncode"]),
                    base64.b64decode(data.get("stdout_b64", "")),
                    base64.b64decode(data.get("stderr_b64", "")),
                )
        except urllib.error.HTTPError as exc:
            # Host responded with an explicit policy/auth error; do not fail over.
            body = exc.read().decode("utf-8", errors="replace")
            try:
                msg = json.loads(body).get("error", body)
            except Exception:
                msg = body
            return 1, b"", f"touchop error (HTTP {exc.code} from {base_url}): {msg}\n".encode("utf-8")
        except Exception as exc:
            network_errors.append(f"{base_url} ({exc})")
            continue

    detail = "; ".join(network_errors)
    return (
        1,
        b"",
        (
            f"touchop: cannot reach any configured host bridge: {detail}.\n"
            "Make sure your biometric host is awake, connected over Tailscale/SSH, and running `touchop serve`.\n"
        ).encode("utf-8"),
    )


def parse_env_file(path: str) -> dict[str, str]:
    out: dict[str, str] = {}
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[len("export ") :].strip()
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in {"'", '"'}:
                v = v[1:-1]
            out[k] = v
    return out


def _mask_chunk(chunk: bytes, secrets_bytes: list[bytes]) -> bytes:
    masked = chunk
    for sec in secrets_bytes:
        if sec in masked:
            masked = masked.replace(sec, CONCEALED_MARKER)
    return masked


def _pump_masked(src_pipe, dst_stream, secrets_bytes: list[bytes]) -> None:
    """Stream lines/chunks from child pipe to dst_stream while redacting secret values."""
    # Sort longest-first to avoid partial replacement of overlapping secrets.
    ordered = sorted({s for s in secrets_bytes if len(s) >= 4}, key=len, reverse=True)
    try:
        while True:
            line = src_pipe.readline()
            if not line:
                break
            dst_stream.write(_mask_chunk(line, ordered))
            dst_stream.flush()
    finally:
        try:
            src_pipe.close()
        except OSError:
            pass


def handle_run(argv: list[str]) -> int:
    env_files: list[str] = []
    account: str | None = None
    no_masking = False
    cmd: list[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--":
            cmd = argv[i + 1 :]
            break
        if a == "--env-file" and i + 1 < len(argv):
            env_files.append(argv[i + 1])
            i += 2
            continue
        if a.startswith("--env-file="):
            env_files.append(a.split("=", 1)[1])
            i += 1
            continue
        if a == "--account" and i + 1 < len(argv):
            account = argv[i + 1]
            i += 2
            continue
        if a.startswith("--account="):
            account = a.split("=", 1)[1]
            i += 1
            continue
        if a == "--no-masking":
            no_masking = True
            i += 1
            continue
        if a.startswith("-"):
            i += 1
            continue
        cmd = argv[i:]
        break

    if not cmd:
        sys.stderr.write("op run: missing command (usage: op run [--env-file=FILE] [--no-masking] -- <command>)\n")
        return 1

    merged_env = dict(os.environ)
    for ef in env_files:
        merged_env.update(parse_env_file(ef))

    refs_to_resolve: list[str] = []
    for v in merged_env.values():
        for m in OP_REF_RE.findall(v):
            if m not in refs_to_resolve:
                refs_to_resolve.append(m)

    resolved: dict[str, str] = {}
    for ref in refs_to_resolve:
        read_args = ["read", "--no-newline", ref]
        if account:
            read_args = ["--account", account, *read_args]
        rc, out, err = call_bridge(read_args)
        if rc != 0:
            sys.stderr.buffer.write(err)
            return rc
        resolved[ref] = out.decode("utf-8")

    for k, v in list(merged_env.items()):
        if "op://" in v:
            merged_env[k] = OP_REF_RE.sub(lambda m: resolved[m.group(0)], v)

    secret_bytes = [val.encode("utf-8") for val in resolved.values() if val]
    if no_masking or not secret_bytes:
        os.execvpe(cmd[0], cmd, merged_env)

    proc = subprocess.Popen(
        cmd,
        env=merged_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    def _forward_sig(signum, _frame):
        try:
            proc.send_signal(signum)
        except OSError:
            pass

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _forward_sig)
        except Exception:
            pass

    t_out = threading.Thread(target=_pump_masked, args=(proc.stdout, sys.stdout.buffer, secret_bytes), daemon=True)
    t_err = threading.Thread(target=_pump_masked, args=(proc.stderr, sys.stderr.buffer, secret_bytes), daemon=True)
    t_out.start()
    t_err.start()
    rc = proc.wait()
    t_out.join()
    t_err.join()
    return rc


def strip_local_io_flags(argv: list[str]) -> tuple[list[str], str | None, str | None]:
    """Strip -i/--in-file and -o/--out-file so file I/O stays strictly local to the client."""
    cleaned: list[str] = []
    in_file: str | None = None
    out_file: str | None = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in {"-i", "--in-file"} and i + 1 < len(argv):
            in_file = argv[i + 1]
            i += 2
            continue
        if a.startswith("--in-file=") or a.startswith("-i="):
            in_file = a.split("=", 1)[1]
            i += 1
            continue
        if a in {"-o", "--out-file"} and i + 1 < len(argv):
            out_file = argv[i + 1]
            i += 2
            continue
        if a.startswith("--out-file=") or a.startswith("-o="):
            out_file = a.split("=", 1)[1]
            i += 1
            continue
        cleaned.append(a)
        i += 1
    return cleaned, in_file, out_file


def _exec_native(argv: list[str]) -> int:
    native = detect_op_binary(exclude=pathlib.Path(sys.argv[0]))
    if not native:
        sys.stderr.write("touchop: native 1Password CLI (`op`) not found on this machine.\n")
        return 1
    os.execv(native, [native, *argv])
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    if should_use_native_op():
        return _exec_native(args)

    if not args or args[0] in {"-h", "--help", "help"}:
        native = detect_op_binary(exclude=pathlib.Path(sys.argv[0]))
        if native:
            os.execv(native, [native, *args])
        sys.stdout.write(
            "touchop op shim (forwards read/run/inject commands to your remote biometric host).\n"
            "Set OP_SERVICE_ACCOUNT_TOKEN or TOUCHOP_DISABLE=1 to use the native op binary.\n"
        )
        return 0

    for idx, tok in enumerate(args):
        if tok == "run":
            prefix = args[:idx]
            return handle_run([*prefix, *args[idx + 1 :]])
        if not tok.startswith("-"):
            break

    cleaned, in_file, out_file = strip_local_io_flags(args)
    subcmd = next((tok for tok in cleaned if not tok.startswith("-")), "")
    stdin_bytes = b""
    if in_file:
        stdin_bytes = pathlib.Path(in_file).read_bytes()
    elif subcmd == "inject" and not sys.stdin.isatty():
        stdin_bytes = sys.stdin.buffer.read()

    rc, out, err = call_bridge(cleaned, stdin_bytes=stdin_bytes)
    if err:
        sys.stderr.buffer.write(err)
    if out_file and rc == 0:
        pathlib.Path(out_file).write_bytes(out)
    elif out:
        sys.stdout.buffer.write(out)
    return rc


if __name__ == "__main__":
    sys.exit(main())
