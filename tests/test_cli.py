"""Command-line interface tests."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import add_generated_tests

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

SAFE = '<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>'
EVENT = '<svg onload="alert(1)"><rect/></svg>'
SCRIPT = '<svg><script>alert(1)</script><rect/></svg>'
EXTERNAL = '<svg><image href="https://evil.example/x.png"/></svg>'
MALFORMED = '<!DOCTYPE svg><svg/>'


def _environment():
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
    return env


def run_cli(arguments, input_bytes=None):
    return subprocess.run(
        [sys.executable, "-m", "pysvgcage"] + list(arguments),
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_environment(),
        check=False,
    )


class CliExplicitTests(unittest.TestCase):
    def test_version(self):
        completed = run_cli(["--version"])
        self.assertEqual(completed.returncode, 0)
        self.assertIn(b"pysvgcage 1.0.0", completed.stdout)

    def test_no_arguments_is_usage_error(self):
        self.assertEqual(run_cli([]).returncode, 2)

    def test_unknown_command_is_usage_error(self):
        self.assertEqual(run_cli(["unknown"]).returncode, 2)

    def test_unknown_option_is_usage_error(self):
        self.assertEqual(run_cli(["audit", "-", "--unknown"], b"<svg/>").returncode, 2)

    def test_audit_safe_stdin_json(self):
        completed = run_cli(["audit", "-", "--json"], SAFE.encode())
        self.assertEqual(completed.returncode, 0)
        self.assertTrue(json.loads(completed.stdout.decode())["safe"])

    def test_audit_unsafe_stdin_json(self):
        completed = run_cli(["audit", "-", "--json"], EVENT.encode())
        self.assertEqual(completed.returncode, 1)
        payload = json.loads(completed.stdout.decode())
        self.assertFalse(payload["safe"])
        self.assertEqual(payload["findings"][0]["code"], "PYSVGCAGE_EVENT_HANDLER_ATTRIBUTE")

    def test_validate_safe_stdin(self):
        self.assertEqual(run_cli(["validate", "-"], SAFE.encode()).returncode, 0)

    def test_validate_unsafe_stdin(self):
        self.assertEqual(run_cli(["validate", "-"], EVENT.encode()).returncode, 1)

    def test_sanitize_safe_stdout(self):
        completed = run_cli(["sanitize", "-"], SAFE.encode())
        self.assertEqual(completed.returncode, 0)
        self.assertIn(b"<svg", completed.stdout)

    def test_sanitize_unsafe_stdout_exit_one(self):
        completed = run_cli(["sanitize", "-"], SCRIPT.encode())
        self.assertEqual(completed.returncode, 1)
        self.assertNotIn(b"<script", completed.stdout.lower())

    def test_sanitize_strict_unsafe_writes_no_output(self):
        completed = run_cli(["sanitize", "-", "--strict"], EVENT.encode())
        self.assertEqual(completed.returncode, 1)
        self.assertEqual(completed.stdout, b"")
        self.assertNotIn(b"\x1b", completed.stderr)

    def test_sanitize_file_output(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "in.svg"
            target = Path(folder) / "out.svg"
            source.write_text(EVENT, encoding="utf-8")
            completed = run_cli(["sanitize", str(source), "--out", str(target)])
            self.assertEqual(completed.returncode, 1)
            self.assertTrue(target.exists())
            self.assertNotIn("onload", target.read_text(encoding="utf-8"))

    def test_malformed_input_is_unsafe_not_usage(self):
        completed = run_cli(["audit", "-", "--json"], MALFORMED.encode())
        self.assertEqual(completed.returncode, 1)
        self.assertEqual(json.loads(completed.stdout.decode())["findings"][0]["code"], "PYSVGCAGE_DOCTYPE_FORBIDDEN")

    def test_missing_file_is_usage_error(self):
        completed = run_cli(["audit", "definitely-missing-pysvgcage-input.svg"])
        self.assertEqual(completed.returncode, 2)
        self.assertNotIn(b"\x1b", completed.stderr)

    def test_max_bytes_limit(self):
        completed = run_cli(["audit", "-", "--max-bytes", "3"], b"<svg/>")
        self.assertEqual(completed.returncode, 1)
        self.assertIn(b"PYSVGCAGE_MAX_BYTES", completed.stdout)


CLI_MATRIX = [
    (command, payload_name, json_output)
    for command in ("audit", "validate", "sanitize")
    for payload_name in ("safe", "event", "script", "external", "malformed")
    for json_output in (False, True)
]
PAYLOADS = {
    "safe": SAFE,
    "event": EVENT,
    "script": SCRIPT,
    "external": EXTERNAL,
    "malformed": MALFORMED,
}


class GeneratedCliMatrixTests(unittest.TestCase):
    pass


def _cli_matrix_body(self, vector):
    command, payload_name, json_output = vector
    arguments = [command, "-"]
    if json_output:
        arguments.append("--json")
    completed = run_cli(arguments, PAYLOADS[payload_name].encode())
    expected = 0 if payload_name == "safe" else 1
    self.assertEqual(completed.returncode, expected, vector)
    self.assertNotIn(b"\x1b", completed.stderr)
    if json_output:
        payload = json.loads(completed.stdout.decode())
        self.assertIn("findings", payload)
        if command == "sanitize" and payload_name != "malformed":
            self.assertIn("svg", payload)


add_generated_tests(GeneratedCliMatrixTests, "cli_matrix", CLI_MATRIX, _cli_matrix_body)


if __name__ == "__main__":
    unittest.main()
