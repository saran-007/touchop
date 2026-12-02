"""Default-deny security policy engine and canonical argv builder for touchop.

Every remote `op` request is parsed against an explicit per-command schema.
Only positively recognized subcommands, allowlisted long flags (plus `-v` and
`-n` on `read`), validated flag values, and validated positional arguments are
accepted. The server executes ONLY the reconstructed canonical argv returned by
`validate_request`, never the raw caller argv.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
from typing import Any


@dataclass(frozen=True)
class FlagSpec:
    kind: str  # "bool" or "str"
    choices: frozenset[str] | None = None


@dataclass(frozen=True)
class CommandSchema:
    tokens: tuple[str, ...]
    flags: dict[str, FlagSpec]
    min_positionals: int = 0
    max_positionals: int = 0
    short_aliases: dict[str, str] | None = None  # exact single-char short flag -> canonical --long


# Safe global flags permitted on read/query commands (never --config, --session, --debug, --help).
SAFE_GLOBAL_FLAGS: dict[str, FlagSpec] = {
    "--account": FlagSpec("str"),
    "--format": FlagSpec("str", frozenset({"human-readable", "json"})),
    "--encoding": FlagSpec("str", frozenset({"utf-8", "UTF-8", "shift_jis", "SHIFT_JIS", "gbk", "GBK"})),
    "--iso-timestamps": FlagSpec("bool"),
    "--no-color": FlagSpec("bool"),
    "--cache": FlagSpec("bool"),
}

# Explicit default-deny per-command schemas.
# Host file-I/O and destructive flags (-o/--out-file, -i/--in-file, --file-mode,
# -f/--force, --env-file, --config, --session, --share-link, etc.) are NEVER listed.
COMMAND_SCHEMAS: dict[tuple[str, ...], CommandSchema] = {
    ("whoami",): CommandSchema(
        tokens=("whoami",),
        flags={},
        min_positionals=0,
        max_positionals=0,
    ),
    ("account", "list"): CommandSchema(
        tokens=("account", "list"),
        flags={},
        min_positionals=0,
        max_positionals=0,
    ),
    ("account", "get"): CommandSchema(
        tokens=("account", "get"),
        flags={},
        min_positionals=0,
        max_positionals=0,
    ),
    ("vault", "list"): CommandSchema(
        tokens=("vault", "list"),
        flags={
            "--group": FlagSpec("str"),
            "--user": FlagSpec("str"),
            "--permission": FlagSpec("str"),
        },
        min_positionals=0,
        max_positionals=0,
    ),
    ("vault", "get"): CommandSchema(
        tokens=("vault", "get"),
        flags={},
        min_positionals=1,
        max_positionals=1,
    ),
    ("item", "list"): CommandSchema(
        tokens=("item", "list"),
        flags={
            "--vault": FlagSpec("str"),
            "--categories": FlagSpec("str"),
            "--tags": FlagSpec("str"),
            "--favorite": FlagSpec("bool"),
            "--include-archive": FlagSpec("bool"),
            "--long": FlagSpec("bool"),
        },
        min_positionals=0,
        max_positionals=0,
    ),
    ("item", "get"): CommandSchema(
        tokens=("item", "get"),
        flags={
            "--vault": FlagSpec("str"),
            "--fields": FlagSpec("str"),
            "--include-archive": FlagSpec("bool"),
            "--otp": FlagSpec("bool"),
            "--reveal": FlagSpec("bool"),
        },
        min_positionals=1,
        max_positionals=1,
    ),
    ("document", "list"): CommandSchema(
        tokens=("document", "list"),
        flags={
            "--vault": FlagSpec("str"),
            "--include-archive": FlagSpec("bool"),
        },
        min_positionals=0,
        max_positionals=0,
    ),
    ("document", "get"): CommandSchema(
        tokens=("document", "get"),
        flags={
            "--vault": FlagSpec("str"),
            "--include-archive": FlagSpec("bool"),
        },
        min_positionals=1,
        max_positionals=1,
    ),
    ("read",): CommandSchema(
        tokens=("read",),
        flags={
            "--no-newline": FlagSpec("bool"),
        },
        min_positionals=1,
        max_positionals=1,
        short_aliases={"-n": "--no-newline"},
    ),
    ("inject",): CommandSchema(
        tokens=("inject",),
        flags={},
        min_positionals=0,
        max_positionals=0,
    ),
}

# Two-word command groups whose second token identifies the subcommand.
TWO_WORD_GROUPS = frozenset({k[0] for k in COMMAND_SCHEMAS if len(k) == 2})

# Matches op://<vault>/<item>/<field...> strictly for `op read`.
OP_READ_URI_RE = re.compile(r"^op://([^/\s]+)/([^/\s]+)/(.+)$")

# Matches all op://<vault>/... references inside `op inject` stdin templates.
OP_URI_VAULT_RE = re.compile(r"op://([^/\s'\"`{}]+)/")

MAX_ARGS = 64
MAX_ARG_LEN = 4096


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


def _is_safe_value(val: str) -> bool:
    if not val or len(val) > MAX_ARG_LEN:
        return False
    if val.startswith("-"):
        return False
    if any(ch in val for ch in ("\x00", "\r", "\n")):
        return False
    return True


def _validate_vault_policy(
    schema: CommandSchema,
    flag_values: dict[str, str | None],
    positionals: list[str],
    stdin_bytes: bytes,
    allowed_vaults: list[str],
) -> tuple[bool, str]:
    if not allowed_vaults:
        return True, "ok"

    allowed_norm = {v.strip().lower() for v in allowed_vaults if v.strip()}
    if not allowed_norm:
        return True, "ok"

    key = schema.tokens

    # Metadata/health commands do not read secrets from a specific vault.
    if key in {("whoami",), ("account", "list"), ("account", "get"), ("vault", "list")}:
        return True, "ok"

    if key == ("read",):
        m = OP_READ_URI_RE.match(positionals[0])
        if not m:
            return False, "vault policy requires an op://<vault>/<item>/<field> reference"
        vault = m.group(1)
        if vault.strip().lower() not in allowed_norm:
            return False, f"vault not allowed by policy: {vault}"
        return True, "ok"

    if key == ("inject",):
        text = stdin_bytes.decode("utf-8", errors="replace")
        for vault in OP_URI_VAULT_RE.findall(text):
            if vault.strip().lower() not in allowed_norm:
                return False, f"vault not allowed by policy in inject template: {vault}"
        return True, "ok"

    if key == ("vault", "get"):
        target = positionals[0]
        if target.strip().lower() not in allowed_norm:
            return False, f"vault not allowed by policy: {target}"
        return True, "ok"

    if key in {("item", "get"), ("item", "list"), ("document", "get"), ("document", "list")}:
        vault = flag_values.get("--vault")
        if not vault:
            return False, f"vault policy requires --vault for op {' '.join(key)}"
        if vault.strip().lower() not in allowed_norm:
            return False, f"vault not allowed by policy: {vault}"
        return True, "ok"

    return False, f"command not covered by vault policy: {' '.join(key)}"


def validate_request(
    args: Any,
    stdin_bytes: bytes = b"",
    allowed_vaults: list[str] | None = None,
) -> tuple[bool, str, list[str]]:
    """Validate remote `op` arguments and build a strict canonical argv.

    Returns (allowed, reason, canonical_args). On success, `canonical_args` is
    reconstructed strictly from validated command tokens, canonical `--flag` or
    `--flag=value` tokens, and validated positionals (separated by `--` when
    present). Callers MUST execute `canonical_args`, never the raw input `args`.
    """
    if not isinstance(args, list) or not args or not all(isinstance(a, str) and a != "" for a in args):
        return False, "args must be a non-empty list of non-empty strings", []

    if len(args) > MAX_ARGS:
        return False, "too many arguments", []

    for a in args:
        if len(a) > MAX_ARG_LEN:
            return False, "argument too long", []
        if any(ch in a for ch in ("\x00", "\r", "\n")):
            return False, "control character in argument", []

    # Exact standalone version check: only `["--version"]` or `["-v"]`.
    if args in (["--version"], ["-v"]):
        return True, "ok", ["--version"]

    # Pass 1: Identify leading global flags and the command tokens (1 or 2 words).
    # Only strictly recognized SAFE_GLOBAL_FLAGS may appear before the command.
    cmd_tokens: list[str] = []
    pre_flag_tokens: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            return False, "unexpected '--' before subcommand", []
        if tok.startswith("--"):
            fname = tok.split("=", 1)[0]
            spec = SAFE_GLOBAL_FLAGS.get(fname)
            if spec is None:
                return False, f"disallowed flag: {fname}", []
            pre_flag_tokens.append(tok)
            if spec.kind == "str" and "=" not in tok:
                if i + 1 >= len(args):
                    return False, f"flag {fname} requires a value", []
                pre_flag_tokens.append(args[i + 1])
                i += 2
            else:
                i += 1
            continue
        if tok.startswith("-"):
            return False, f"disallowed short flag before subcommand: {tok}", []

        # Positional command token
        cmd_tokens.append(tok)
        i += 1
        if len(cmd_tokens) == 1:
            if cmd_tokens[0] in TWO_WORD_GROUPS:
                continue
            break
        if len(cmd_tokens) == 2:
            break

    cmd_key = tuple(cmd_tokens)
    schema = COMMAND_SCHEMAS.get(cmd_key)
    if schema is None:
        return False, f"disallowed op subcommand: {' '.join(cmd_tokens) or '<none>'}", []

    allowed_flags: dict[str, FlagSpec] = {**SAFE_GLOBAL_FLAGS, **schema.flags}
    short_aliases: dict[str, str] = schema.short_aliases or {}

    # Pass 2: Strictly parse all remaining tokens + leading global flags against schema.
    remaining = [*pre_flag_tokens, *args[i:]]
    canonical_flags: list[str] = []
    seen_flags: set[str] = set()
    flag_values: dict[str, str | None] = {}
    positionals: list[str] = []

    j = 0
    after_double_dash = False
    while j < len(remaining):
        tok = remaining[j]

        if not after_double_dash and tok == "--":
            after_double_dash = True
            j += 1
            continue

        if not after_double_dash and tok.startswith("-"):
            if tok.startswith("--"):
                if "=" in tok:
                    fname, eq_val = tok.split("=", 1)
                    has_eq = True
                else:
                    fname, eq_val = tok, ""
                    has_eq = False
                spec = allowed_flags.get(fname)
                if spec is None:
                    return False, f"disallowed flag: {fname}", []
                if fname in seen_flags:
                    return False, f"duplicate flag: {fname}", []
                seen_flags.add(fname)

                if spec.kind == "bool":
                    if has_eq:
                        norm_bool = eq_val.lower()
                        if norm_bool not in {"true", "false"}:
                            return False, f"invalid boolean value for {fname}", []
                        canonical_flags.append(f"{fname}={norm_bool}")
                        flag_values[fname] = norm_bool
                    else:
                        canonical_flags.append(fname)
                        flag_values[fname] = "true"
                    j += 1
                    continue

                # String flag: require non-empty value not starting with '-'.
                if has_eq:
                    val = eq_val
                    j += 1
                else:
                    if j + 1 >= len(remaining):
                        return False, f"flag {fname} requires a value", []
                    val = remaining[j + 1]
                    j += 2

                if not _is_safe_value(val):
                    return False, f"invalid value for {fname}", []
                if spec.choices is not None and val not in spec.choices:
                    return False, f"unsupported value for {fname}: {val}", []

                canonical_flags.append(f"{fname}={val}")
                flag_values[fname] = val
                continue

            # Single-dash token: NEVER allow clusters, attached values, or '=' forms.
            # Only exact allowlisted single-character aliases (e.g. `-n` on `read`) pass.
            if tok in short_aliases:
                canon_name = short_aliases[tok]
                if canon_name in seen_flags:
                    return False, f"duplicate flag: {canon_name}", []
                seen_flags.add(canon_name)
                canonical_flags.append(canon_name)
                flag_values[canon_name] = "true"
                j += 1
                continue

            return False, f"disallowed short flag: {tok}", []

        # Positional argument (must never start with '-' even after '--').
        if not _is_safe_value(tok):
            return False, f"invalid positional argument: {tok}", []
        positionals.append(tok)
        j += 1

    if not (schema.min_positionals <= len(positionals) <= schema.max_positionals):
        return (
            False,
            f"op {' '.join(cmd_key)} expects {schema.min_positionals}..{schema.max_positionals} positional arg(s), got {len(positionals)}",
            [],
        )

    if cmd_key == ("read",) and not OP_READ_URI_RE.match(positionals[0]):
        return False, "op read argument must be an op://<vault>/<item>/<field> reference", []

    ok_vault, vault_reason = _validate_vault_policy(
        schema=schema,
        flag_values=flag_values,
        positionals=positionals,
        stdin_bytes=stdin_bytes,
        allowed_vaults=allowed_vaults or [],
    )
    if not ok_vault:
        return False, vault_reason, []

    canonical_args: list[str] = [*schema.tokens, *canonical_flags]
    if positionals:
        canonical_args.append("--")
        canonical_args.extend(positionals)

    return True, "ok", canonical_args
