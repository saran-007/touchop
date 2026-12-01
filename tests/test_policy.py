"""Unit tests for touchop security policy engine."""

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


class TestCommandPolicy(unittest.TestCase):
    def test_allowed_read_commands(self) -> None:
        for args in [
            ["--version"],
            ["-v"],
            ["whoami"],
            ["account", "list"],
            ["vault", "list"],
            ["vault", "get", "Dev"],
            ["item", "list", "--vault", "Dev"],
            ["item", "get", "MySecret", "--vault", "Dev", "--reveal"],
            ["read", "op://Dev/MySecret/password"],
            ["--account", "team.1password.com", "read", "--no-newline", "op://Dev/API/token"],
            ["document", "get", "cert.pem", "--vault", "Dev"],
            ["inject"],
        ]:
            ok, reason, _ = validate_request(args)
            self.assertTrue(ok, f"expected allowed for {args}, got {reason}")

    def test_blocks_mutations_and_dangerous_commands(self) -> None:
        for args in [
            ["item", "delete", "MySecret"],
            ["item", "create", "--category", "login"],
            ["item", "edit", "MySecret", "password=123"],
            ["vault", "delete", "Dev"],
            ["run", "--", "sh", "-c", "id"],
            ["signin"],
            ["signout"],
            ["service-account", "create", "bot"],
            ["user", "delete", "alice"],
            [],
            ["read", "op://Dev/A/b\x00c"],
        ]:
            ok, _, _ = validate_request(args)
            self.assertFalse(ok, f"expected blocked for {args}")

    def test_blocks_host_file_io_flags(self) -> None:
        for args in [
            ["read", "op://Dev/A/b", "-o", "/tmp/pwned"],
            ["read", "op://Dev/A/b", "--out-file=/tmp/pwned"],
            ["inject", "-i", "/etc/passwd"],
            ["inject", "--in-file=/etc/passwd"],
            ["read", "--config", "/tmp/cfg", "op://Dev/A/b"],
            ["read", "--env-file=.env", "op://Dev/A/b"],
            ["vault", "list", "--session", "abc"],
        ]:
            ok, _, _ = validate_request(args)
            self.assertFalse(ok, f"expected blocked flag for {args}")


class TestVaultAllowlist(unittest.TestCase):
    def test_read_vault_enforcement(self) -> None:
        vaults = ["Agent Runtime Secrets", "Dev"]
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
        self.assertTrue(validate_request(["vault", "get", "Dev"], allowed_vaults=vaults)[0])
        self.assertFalse(validate_request(["vault", "get", "Personal"], allowed_vaults=vaults)[0])


if __name__ == "__main__":
    unittest.main()
