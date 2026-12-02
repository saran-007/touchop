"""Integration tests for TouchopServer + touchop.shim end-to-end."""

from __future__ import annotations

import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from touchop.config import save_host_config, write_secret_file
from touchop.server import TouchopServer

MOCK_OP_SCRIPT = """#!/usr/bin/env python3
import sys, re

args = sys.argv[1:]
if args == ["--version"]:
    print("2.99.0-mock")
    raise SystemExit(0)
if "read" in args:
    ref = [a for a in args if a.startswith("op://")][0]
    val = {
        "op://Dev/API/token": "super-secret-token-98765",
        "op://Dev/DB/pass": "db-pass-43210",
    }.get(ref)
    if val is None:
        sys.stderr.write(f"not found: {ref}\\n")
        raise SystemExit(1)
    if "--no-newline" in args:
        sys.stdout.write(val)
    else:
        print(val)
    raise SystemExit(0)
if "inject" in args:
    data = sys.stdin.read()
    data = data.replace("{{ op://Dev/API/token }}", "super-secret-token-98765")
    sys.stdout.write(data)
    raise SystemExit(0)
if args[:2] == ["vault", "list"]:
    print("ID  NAME\\n1   Dev")
    raise SystemExit(0)
sys.stderr.write(f"unexpected mock args: {args}\\n")
raise SystemExit(2)
"""


class TestBridgeEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.mock_op = self.root / "mock-op"
        self.mock_op.write_text(MOCK_OP_SCRIPT, encoding="utf-8")
        os.chmod(self.mock_op, stat.S_IRWXU)

        self.cfg_dir = self.root / "cfg"
        self.cfg_path = self.cfg_dir / "host.json"
        self.tok_path = self.cfg_dir / "token"
        self.log_path = self.root / "audit.log"

        self.token = "test-bearer-token-0123456789abcdef"
        write_secret_file(self.tok_path, self.token + "\n")
        save_host_config(
            {
                "bind_host": "127.0.0.1",
                "port": 0,
                "allowed_ips": ["127.0.0.1"],
                "allowed_tailscale_nodes": [],
                "allowed_vaults": ["Dev"],
                "default_account": "team.1password.com",
                "require_confirm": False,
                "timeout_seconds": 30,
                "max_payload_bytes": 1024 * 1024,
                "rate_limit_per_minute": 100,
                "op_bin": str(self.mock_op),
                "log_path": str(self.log_path),
            },
            self.cfg_path,
        )

        self.bridge = TouchopServer(cfg_path=self.cfg_path, tok_path=self.tok_path)
        self.httpd = self.bridge.create_http_server("127.0.0.1", 0)
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def _run_shim(self, args: list[str], extra_env: dict[str, str] | None = None, stdin_data: bytes | None = None):
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.root),
            "TOUCHOP_CONFIG_DIR": str(self.cfg_dir),
            "TOUCHOP_URLS": self.url,
            "TOUCHOP_TOKEN": self.token,
            "PYTHONPATH": str(pathlib.Path(__file__).resolve().parent.parent),
        }
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, "-m", "touchop.shim", *args],
            env=env,
            input=stdin_data,
            capture_output=True,
            timeout=15,
        )

    def test_health_and_auth(self) -> None:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(f"{self.url}/health", headers={"Authorization": f"Bearer {self.token}"})
        with opener.open(req, timeout=5) as r:
            body = json.loads(r.read().decode())
            self.assertEqual(body["status"], "ok")
            self.assertTrue(body["vault_policy_active"])

        bad = urllib.request.Request(f"{self.url}/health", headers={"Authorization": "Bearer wrong"})
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            opener.open(bad, timeout=5)
        self.assertEqual(ctx.exception.code, 401)
        ctx.exception.close()

    def test_read_and_vault_policy_and_audit_log(self) -> None:
        res = self._run_shim(["read", "--no-newline", "op://Dev/API/token"])
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        self.assertEqual(res.stdout.decode(), "super-secret-token-98765")

        blocked = self._run_shim(["read", "op://Personal/Bank/pin"])
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("vault not allowed", blocked.stderr.decode())

        # Audit log must never record secret values.
        audit = self.log_path.read_text(encoding="utf-8")
        self.assertIn("op://Dev/API/token", audit)
        self.assertNotIn("super-secret-token-98765", audit)

    def test_op_run_injects_and_masks_secrets(self) -> None:
        env_file = self.root / ".env.tpl"
        env_file.write_text("API_TOKEN=op://Dev/API/token\nPLAIN=hello\n", encoding="utf-8")

        # Masked by default: child sees real secret, but printing it gets redacted.
        res = self._run_shim(
            [
                "run",
                "--env-file",
                str(env_file),
                "--",
                sys.executable,
                "-c",
                "import os; assert os.environ['API_TOKEN']=='super-secret-token-98765'; print('got:', os.environ['API_TOKEN'], os.environ['PLAIN'])",
            ]
        )
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        out = res.stdout.decode()
        self.assertNotIn("super-secret-token-98765", out)
        self.assertIn("<concealed by touchop>", out)
        self.assertIn("hello", out)

        # Unmasked when --no-masking is explicitly requested.
        res2 = self._run_shim(
            [
                "run",
                "--no-masking",
                f"--env-file={env_file}",
                "--",
                sys.executable,
                "-c",
                "import os; print(os.environ['API_TOKEN'])",
            ]
        )
        self.assertEqual(res2.returncode, 0, res2.stderr.decode())
        self.assertEqual(res2.stdout.decode().strip(), "super-secret-token-98765")

    def test_inject_with_local_files(self) -> None:
        in_f = self.root / "in.tpl"
        out_f = self.root / "out.txt"
        in_f.write_text("TOKEN={{ op://Dev/API/token }}\n", encoding="utf-8")
        res = self._run_shim(["inject", "-i", str(in_f), "-o", str(out_f)])
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        self.assertEqual(out_f.read_text(encoding="utf-8"), "TOKEN=super-secret-token-98765\n")

    def test_failover_to_second_url(self) -> None:
        res = self._run_shim(
            ["--version"],
            extra_env={"TOUCHOP_URLS": f"http://127.0.0.1:1,{self.url}"},
        )
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        self.assertEqual(res.stdout.decode().strip(), "2.99.0-mock")

    def test_non_tty_open_stdin_does_not_hang(self) -> None:
        # Spawn with an open stdin pipe that never closes; vault list must still finish quickly.
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.root),
            "TOUCHOP_CONFIG_DIR": str(self.cfg_dir),
            "TOUCHOP_URLS": self.url,
            "TOUCHOP_TOKEN": self.token,
            "PYTHONPATH": str(pathlib.Path(__file__).resolve().parent.parent),
        }
        proc = subprocess.Popen(
            [sys.executable, "-m", "touchop.shim", "vault", "list"],
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            proc.wait(timeout=5)
            self.assertEqual(proc.returncode, 0)
            self.assertIn(b"Dev", proc.stdout.read())
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream:
                    stream.close()
            if proc.poll() is None:
                proc.kill()

    def test_doctor_json_output(self) -> None:
        write_secret_file(self.cfg_dir / "urls", self.url + "\n")
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.root),
            "TOUCHOP_CONFIG_DIR": str(self.cfg_dir),
            "PYTHONPATH": str(pathlib.Path(__file__).resolve().parent.parent),
        }
        # Point host.json at the live ephemeral port so both host and client health checks pass.
        cfg = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        cfg["port"] = self.port
        save_host_config(cfg, self.cfg_path)

        res = subprocess.run(
            [sys.executable, "-m", "touchop.cli", "doctor", "--json"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertTrue(data["ok"])
        self.assertTrue(data["host"]["health"]["ok"])
        self.assertTrue(data["client"]["checks"][0]["ok"])

    def test_http_rejects_disguised_pflag_file_io_and_pins_op_bin(self) -> None:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for malicious_args in [
            ["inject", "-o/tmp/touchop-should-not-exist"],
            ["inject", "-o=/tmp/touchop-should-not-exist"],
            ["inject", "-i/etc/passwd"],
            ["inject", "-i=/etc/passwd"],
            ["inject", "-fo/tmp/touchop-should-not-exist"],
            ["read", "-no/tmp/touchop-should-not-exist", "op://Dev/API/token"],
            ["read", "--file-mode=0777", "op://Dev/API/token"],
            ["document", "get", "cert.pem", "--vault=Dev", "-o/tmp/touchop-should-not-exist"],
        ]:
            req = urllib.request.Request(
                f"{self.url}/op",
                data=json.dumps({"args": malicious_args, "stdin_b64": ""}).encode("utf-8"),
                headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError, msg=f"expected 403 for {malicious_args}") as ctx:
                opener.open(req, timeout=5)
            self.assertEqual(ctx.exception.code, 403)
            ctx.exception.close()

        # Modifying op_bin in host.json at runtime must not hijack execution (startup pinned).
        cfg = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        cfg["op_bin"] = "/bin/echo"
        save_host_config(cfg, self.cfg_path)
        res = self._run_shim(["--version"])
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.decode().strip(), "2.99.0-mock")


if __name__ == "__main__":
    unittest.main()
