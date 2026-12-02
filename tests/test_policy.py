"""Unit tests for touchop default-deny security policy engine and canonical argv builder."""

from __future__ import annotations

import unittest

from touchop.policy import is_ip_allowed, validate_request


class TestIPAllowlist(unittest.TestCase):
    def test_exact_ip_and_cidr(self) -> None:
        allowed = ["100.64.0.20", "100.64.0.0/10", "127.0.0.1"]
        self.assertTrue(is_ip_allowed("100.64.0.20", allowed))
        self.assertTrue(is_ip_allowed("100.64.1.30", allowed))
        self.assertTrue(is_ip_allowed("127.0.0.1", allowed))
        self.assertFalse(is_ip_allowed("192.168.1.10", allowed))
        self.assertFalse(is_ip_allowed("not-an-ip", allowed))


class TestCommandPolicyAndCanonicalArgv(unittest.TestCase):
    def test_allowed_read_commands_and_canonical_form(self) -> None:
        cases = [
            (["--version"], ["--version"]),
            (["-v"], ["--version"]),
            (["whoami"], ["whoami"]),
            (["account", "list", "--format", "json"], ["account", "list", "--format=json"]),
            (["vault", "list"], ["vault", "list"]),
            (["vault", "get", "Dev"], ["vault", "get", "--", "Dev"]),
            (["item", "list", "--vault", "Dev", "--long"], ["item", "list", "--vault=Dev", "--long"]),
            (
                ["item", "get", "MySecret", "--vault", "Dev", "--reveal"],
                ["item", "get", "--vault=Dev", "--reveal", "--", "MySecret"],
            ),
            (["read", "op://Dev/MySecret/password"], ["read", "--", "op://Dev/MySecret/password"]),
            (
                ["read", "-n", "op://Dev/MySecret/password"],
                ["read", "--no-newline", "--", "op://Dev/MySecret/password"],
            ),
            (
                ["--account", "acme.1password.com", "read", "--no-newline", "op://Dev/API/token"],
                ["read", "--account=acme.1password.com", "--no-newline", "--", "op://Dev/API/token"],
            ),
            (
                ["document", "get", "cert.pem", "--vault", "Dev"],
                ["document", "get", "--vault=Dev", "--", "cert.pem"],
            ),
            (["inject"], ["inject"]),
        ]
        for raw, expected in cases:
            ok, reason, canonical = validate_request(raw)
            self.assertTrue(ok, f"expected allowed for {raw}, got {reason}")
            self.assertEqual(canonical, expected)

    def test_blocks_mutations_and_dangerous_commands(self) -> None:
        for args in [
            ["item", "delete", "MySecret"],
            ["item", "create", "--category", "login"],
            ["item", "edit", "MySecret", "password=123"],
            ["item", "get", "MySecret", "--vault", "Dev", "--share-link"],
            ["vault", "delete", "Dev"],
            ["run", "--", "sh", "-c", "id"],
            ["signin"],
            ["signout"],
            ["service-account", "create", "bot"],
            ["user", "delete", "alice"],
            [],
            ["read", "op://Dev/A/b\x00c"],
            ["read", "op://Dev/A/b\n"],
            ["--version", "-o/tmp/pwned"],
            ["-v", "-i/etc/passwd"],
            ["inject", "extra-positional"],
            ["whoami", "extra"],
            ["read", "op://Dev/A/b", "extra"],
        ]:
            ok, _, canonical = validate_request(args)
            self.assertFalse(ok, f"expected blocked for {args}")
            self.assertEqual(canonical, [])

    def test_blocks_all_pflag_file_io_and_short_flag_spellings(self) -> None:
        bad_flags = [
            # Bare long/short forms
            ["-o", "/tmp/pwned"],
            ["--out-file", "/tmp/pwned"],
            ["-i", "/etc/passwd"],
            ["--in-file", "/etc/passwd"],
            # Equals-joined forms (both short and long)
            ["-o=/tmp/pwned"],
            ["--out-file=/tmp/pwned"],
            ["-i=/etc/passwd"],
            ["--in-file=/etc/passwd"],
            # Attached-value short forms (pflag shorthand)
            ["-o/tmp/pwned"],
            ["-o/Users/victim/.config/touchop/host.json"],
            ["-i/etc/passwd"],
            ["-i/Users/victim/.ssh/id_ed25519"],
            # Clustered short flags
            ["-fo/tmp/pwned"],
            ["-fo=/tmp/pwned"],
            ["-fo", "/tmp/pwned"],
            ["-no/tmp/pwned"],
            ["-no=/tmp/pwned"],
            ["-ni/etc/passwd"],
            ["-fi/etc/passwd"],
            ["-fno/tmp/pwned"],
            ["-nf"],
            # Force, file-mode, config, session, env-file, debug, unknown flags
            ["-f"],
            ["--force"],
            ["--file-mode", "0777"],
            ["--file-mode=0777"],
            ["--config", "/tmp/cfg"],
            ["--config=/tmp/cfg"],
            ["--env-file=.env"],
            ["--session", "abc"],
            ["--session=abc"],
            ["--debug"],
            ["--unknown-flag"],
            ["-x"],
            ["-xyz"],
        ]

        # Test before and after each file-capable and read command.
        base_cmds = [
            ["inject"],
            ["read", "op://Dev/A/b"],
            ["document", "get", "cert.pem", "--vault", "Dev"],
            ["item", "get", "MySecret", "--vault", "Dev"],
            ["vault", "list"],
        ]
        for base in base_cmds:
            for bad in bad_flags:
                for variant in ([*base, *bad], [*bad, *base]):
                    ok, _, canonical = validate_request(variant)
                    self.assertFalse(ok, f"bypass allowed: {variant}")
                    self.assertEqual(canonical, [])

    def test_blocks_duplicate_flags_and_flag_like_values(self) -> None:
        for args in [
            ["item", "get", "DB", "--vault", "Dev", "--vault", "Personal"],
            ["item", "get", "DB", "--vault=Dev", "--vault=Personal"],
            ["item", "get", "DB", "--vault", "-o/tmp/pwned"],
            ["item", "get", "-o/tmp/pwned", "--vault", "Dev"],
            ["item", "get", "--vault", "Dev", "--", "-o/tmp/pwned"],
            ["account", "list", "--format", "xml"],
            ["--account", "-i/etc/passwd", "vault", "list"],
            ["inject", "-n"],
        ]:
            ok, _, canonical = validate_request(args)
            self.assertFalse(ok, f"expected blocked for {args}")
            self.assertEqual(canonical, [])


class TestVaultAllowlist(unittest.TestCase):
    def test_read_vault_enforcement(self) -> None:
        vaults = ["Sandbox-Secrets", "Dev"]
        self.assertTrue(validate_request(["read", "op://Dev/DB/pass"], allowed_vaults=vaults)[0])
        self.assertTrue(validate_request(["read", "op://dev/DB/pass"], allowed_vaults=vaults)[0])
        self.assertFalse(validate_request(["read", "op://Personal/Bank/pin"], allowed_vaults=vaults)[0])
        self.assertFalse(validate_request(["read", "not-an-op-uri"], allowed_vaults=vaults)[0])

    def test_inject_vault_enforcement(self) -> None:
        vaults = ["Dev"]
        good_tpl = b"DB_PASS={{ op://Dev/DB/password }}\nAPI={{ op://Dev/API/key }}\n"
        bad_tpl = b"DB_PASS={{ op://Dev/DB/password }}\nLEAK={{ op://Personal/Bank/pin }}\n"
        self.assertTrue(validate_request(["inject"], stdin_bytes=good_tpl, allowed_vaults=vaults)[0])
        self.assertFalse(validate_request(["inject"], stdin_bytes=bad_tpl, allowed_vaults=vaults)[0])

    def test_item_and_vault_get_enforcement(self) -> None:
        vaults = ["Dev"]
        self.assertTrue(validate_request(["item", "get", "DB", "--vault", "Dev"], allowed_vaults=vaults)[0])
        self.assertTrue(validate_request(["item", "get", "DB", "--vault=Dev"], allowed_vaults=vaults)[0])
        self.assertFalse(validate_request(["item", "get", "DB"], allowed_vaults=vaults)[0])
        self.assertFalse(validate_request(["item", "get", "DB", "--vault", "Personal"], allowed_vaults=vaults)[0])
        self.assertFalse(
            validate_request(["item", "get", "DB", "--vault", "Dev", "--vault", "Personal"], allowed_vaults=vaults)[0]
        )
        self.assertTrue(validate_request(["vault", "get", "Dev"], allowed_vaults=vaults)[0])
        self.assertFalse(validate_request(["vault", "get", "Personal"], allowed_vaults=vaults)[0])


if __name__ == "__main__":
    unittest.main()
