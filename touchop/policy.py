"""Security policy engine for touchop host requests."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

# Strict read-only 1Password CLI allowlist.
ALLOWED_SINGLE_COMMANDS = frozenset({"--version", "-v", "whoami", "read", "inject"})
ALLOWED_COMMAND_PAIRS = frozenset(
    {
        ("account", "list"),
        ("account", "get"),
        ("vault", "list"),
        ("vault", "get"),
        ("item", "list"),
        ("item", "get"),
        ("document", "list"),
        ("document", "get"),
    }
)

# Flags that perform host filesystem I/O or override auth/config must never be accepted remotely.
BLOCKED_FLAGS = frozenset(
    {
        "-o",
        "--out-file",
        "-i",
        "--in-file",
        "--config",
        "--env-file",
        "--session",
    }
)

# Global flags accepted before the subcommand that take a separate value argument.
GLOBAL_VALUE_FLAGS = frozenset({"--account", "--format", "--vault", "--cache"})

# Matches op://<vault>/... references in arguments or inject templates.
OP_URI_VAULT_RE = re.compile(r"op://([^/\s'\"`{}]+)/")


def is_ip_allowed(peer_ip: str, allowed_entries: list[str]) -> bool:
    """Return True if peer_ip matches any exact IP or CIDR entry in allowed_entries."""
    try:
        peer = ipaddress.ip_address(peer_ip)
    except ValueError:
        return False

    for entry in allowed_entries:
        entry = entry.strip()
        if not entry:
            continue
        try:
            if "/" in entry:
                if peer in ipaddress.ip_network(entry, strict=False):
                    return True
            else:
                if peer == ipaddress.ip_address(entry):
                    return True
        except ValueError:
            continue
    return False


def _extract_vault_flag(args: list[str]) -> str | None:
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--vault" and i + 1 < len(args):
            return args[i + 1]
        if a.startswith("--vault="):
            return a.split("=", 1)[1]
        i += 1
    return None


def _extract_command_tokens(args: list[str]) -> tuple[list[str], list[str]]:
    """Return (command_tokens_up_to_2, remaining_positional_args)."""
    cmd_tokens: list[str] = []
    positionals: list[str] = []
    i = 0
    after_double_dash = False
    while i < len(args):
        a = args[i]
        if not after_double_dash and a == "--":
            after_double_dash = True
            i += 1
            continue
        if not after_double_dash and not cmd_tokens and a in {"--version", "-v"}:
            return [a], []
        if not after_double_dash and a.startswith("-"):
            if "=" not in a and (a in GLOBAL_VALUE_FLAGS or a in {"--fields", "--categories", "--tags", "--file-mode"}):
                i += 2
            else:
                i += 1
            continue
        if len(cmd_tokens) < 2 and not (cmd_tokens and cmd_tokens[0] in ALLOWED_SINGLE_COMMANDS):
            cmd_tokens.append(a)
        else:
            positionals.append(a)
        i += 1
    return cmd_tokens, positionals


def _validate_vault_policy(
    cmd_tokens: list[str],
    positionals: list[str],
    args: list[str],
    stdin_bytes: bytes,
    allowed_vaults: list[str],
) -> tuple[bool, str]:
    if not allowed_vaults:
        return True, "ok"

    allowed_norm = {v.strip().lower() for v in allowed_vaults if v.strip()}
    if not allowed_norm:
        return True, "ok"

    primary = cmd_tokens[0]
    pair = (cmd_tokens[0], cmd_tokens[1]) if len(cmd_tokens) >= 2 else None

    # Metadata/health commands do not read secrets from a specific vault.
    if primary in {"--version", "-v", "whoami"} or pair in {("account", "list"), ("account", "get"), ("vault", "list")}:
        return True, "ok"

    if primary == "read":
        uris = [u for a in args for u in OP_URI_VAULT_RE.findall(a)]
        if not uris:
            return False, "vault policy requires an op://<vault>/... reference for op read"
        for v in uris:
            if v.strip().lower() not in allowed_norm:
                return False, f"vault not allowed by policy: {v}"
        return True, "ok"

    if primary == "inject":
        text = stdin_bytes.decode("utf-8", errors="replace")
        uris = OP_URI_VAULT_RE.findall(text)
        for v in uris:
            if v.strip().lower() not in allowed_norm:
                return False, f"vault not allowed by policy in inject template: {v}"
        return True, "ok"

    if pair == ("vault", "get"):
        target = _extract_vault_flag(args) or (positionals[0] if positionals else None)
        if not target or target.strip().lower() not in allowed_norm:
            return False, f"vault not allowed by policy: {target or '<unspecified>'}"
        return True, "ok"

    if pair in {("item", "get"), ("item", "list"), ("document", "get"), ("document", "list")}:
        vault = _extract_vault_flag(args)
        if not vault:
            return False, f"vault policy requires --vault for op {' '.join(pair)}"
        if vault.strip().lower() not in allowed_norm:
            return False, f"vault not allowed by policy: {vault}"
        return True, "ok"

    return False, f"command not covered by vault policy: {' '.join(cmd_tokens)}"


def validate_request(
    args: Any,
    stdin_bytes: bytes = b"",
    allowed_vaults: list[str] | None = None,
) -> tuple[bool, str, list[str]]:
    """Validate remote op arguments and enforce read-only + vault policies.

    Returns (allowed, reason, cmd_tokens).
    """
    if not isinstance(args, list) or not args or not all(isinstance(a, str) and a != "" for a in args):
        return False, "args must be a non-empty list of non-empty strings", []

    if len(args) > 64:
        return False, "too many arguments", []

    for a in args:
        if "\x00" in a:
            return False, "null byte in argument", []
        if a in BLOCKED_FLAGS:
            return False, f"blocked flag: {a}", []
        for bf in BLOCKED_FLAGS:
            if bf.startswith("--") and a.startswith(bf + "="):
                return False, f"blocked flag: {bf}", []

    cmd_tokens, positionals = _extract_command_tokens(args)
    if not cmd_tokens:
        return False, "no subcommand provided", []

    is_allowed_cmd = (
        cmd_tokens[0] in ALLOWED_SINGLE_COMMANDS
        or (len(cmd_tokens) >= 2 and (cmd_tokens[0], cmd_tokens[1]) in ALLOWED_COMMAND_PAIRS)
    )
    if not is_allowed_cmd:
        return False, f"disallowed op subcommand: {' '.join(cmd_tokens)}", cmd_tokens

    ok_vault, vault_reason = _validate_vault_policy(
        cmd_tokens=cmd_tokens,
        positionals=positionals,
        args=args,
        stdin_bytes=stdin_bytes,
        allowed_vaults=allowed_vaults or [],
    )
    if not ok_vault:
        return False, vault_reason, cmd_tokens

    return True, "ok", cmd_tokens
