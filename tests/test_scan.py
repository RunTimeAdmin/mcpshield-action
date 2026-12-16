"""Unit tests for mcp_scan.py beyond the shared scoring fixtures: matching that
stays linear on large config files, report text that a config file cannot
break out of, and inputs the action hands over. Standard library only, like the
scanner."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

import mcp_scan  # noqa: E402

# An 80 KB config took 98 seconds with the old header pattern; linear matching
# takes milliseconds.
_N = 80_000
_SECRET = "abcdefgh12345678"

# Each timing check runs in a child process that exits 3 if scoring took a
# second or more. A regex can't be interrupted in-process, so the parent's
# timeout is what stops a regression from hanging the job.
_CHILD = """
import sys, time
sys.path.insert(0, sys.argv[1])
import mcp_scan
text = sys.stdin.buffer.read().decode("utf-8")
start = time.perf_counter()
if sys.argv[2] == "config":
    for server in mcp_scan.parse_config_text(text):
        mcp_scan.calculate_risk_score(server)
else:
    mcp_scan.calculate_risk_score({"command": text})
sys.exit(0 if time.perf_counter() - start < 1.0 else 3)
"""


def _score_command(command: str) -> dict:
    return mcp_scan.calculate_risk_score({"command": command})


class LinearTimeTest(unittest.TestCase):
    def assert_fast(self, label: str, text: str, mode: str = "command") -> None:
        try:
            done = subprocess.run(
                [sys.executable, "-I", "-c", _CHILD, str(_ROOT), mode],
                input=text.encode("utf-8"),
                capture_output=True,
                timeout=10,
            )
        except subprocess.TimeoutExpired:
            self.fail(f"{label}: still running after 10 s")
        detail = done.stderr.decode("utf-8", "replace")[-300:] or "took 1 s or more"
        self.assertEqual(done.returncode, 0, f"{label}: {detail}")

    def test_header_value_before_a_long_whitespace_run(self):
        for pad in (" ", "\t", " ", "\f"):
            self.assert_fast(repr(pad), f"node --header Authorization:{_SECRET}{pad * _N}y")

    def test_header_value_ending_at_a_line_break(self):
        shapes = {
            "lf": "-H A:" + " " * _N + "\nx",
            "cr": "-H A:" + " " * _N + "\rx",
            "many headers": ",-H A:" * (_N // 6) + "\nx",
        }
        for name, command in shapes.items():
            self.assert_fast(name, command)

    def test_argument_shapes(self):
        shapes = {
            "flag then spaces then a dash": "-a" + " " * _N + "-",
            "many flags": " -a" * (_N // 3),
            "long flag name": "-" + "a" * _N,
            "long assignment name": "A" * _N + "=",
            "many quoted names": '"a' * (_N // 2),
            "many argument secrets": " KEY=Abcdefg1" * (_N // 13),
            "unclosed redaction markers": "[REDACTED " * (_N // 10),
        }
        for name, command in shapes.items():
            self.assert_fast(name, command)

    def test_env_values_in_a_config_file(self):
        for text in ("<", "Bearer ", "Basic a1", "postgres://a:", "x.", "A_", "https://u:", "KEY=Abcdefg1 "):
            env = {"API_KEY": text * (_N // len(text))}
            config = json.dumps({"mcpServers": {"local": {"command": "npx", "env": env}}})
            self.assert_fast(text, config, mode="config")

    def test_remote_server_header_in_a_config_file(self):
        config = json.dumps(
            {
                "mcpServers": {
                    "remote": {
                        "url": "https://mcp.example.com/sse",
                        "headers": {"Authorization": f"Bearer {_SECRET}{' ' * _N}y"},
                    }
                }
            }
        )
        self.assert_fast("config", config, mode="config")


class SecretsInArgumentsTest(unittest.TestCase):
    def test_credential_argument_is_found(self):
        factors = _score_command("npx server --api-key q8Zr3TnW1vKx7YpL")["factors"]
        self.assertIn("Hardcoded credential in config: secret in command argument", factors)

    def test_setting_path_and_reference_are_not_credentials(self):
        for command in (
            "npx server --sort-key createdAt",
            "npx server --password ./secrets/pw.txt",
            "npx server --api-key ${API_KEY}",
        ):
            factors = _score_command(command)["factors"]
            self.assertFalse(any("Hardcoded credential" in f for f in factors), command)


class SecretsInEnvValuesTest(unittest.TestCase):
    def test_shared_cases(self):
        cases = json.loads((_ROOT / "test-fixtures" / "env_secret_cases.json").read_text(encoding="utf-8"))
        for case in cases:
            with self.subTest(case["name"]):
                self.assertEqual(mcp_scan.env_secret_types(case["env"]), case["types"])

    def test_key_is_reported_by_type_and_never_by_value(self):
        key = "q8Zr3TnW1vKx7YpL"
        env = {"ACME_API_KEY": key}
        config = {"mcpServers": {
            "local": {"command": "npx", "args": ["-y", "some-server"], "env": env},
            "remote": {"url": "https://mcp.example.com/mcp", "env": env},
        }}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "mcp.json")
            path.write_text(json.dumps(config), encoding="utf-8")
            rows = mcp_scan._scan_paths([path])
        self.assertEqual([row["score"] for row in rows], [45.0, 45.0])
        for row in rows:
            self.assertIn("Hardcoded credential in config: secret in environment variable", row["factors"])
        self.assertNotIn(key, json.dumps(rows))

    def test_a_value_pasted_into_a_name_is_not_kept(self):
        token = "ghp_" + "a1B2c3D4e5F6" * 3
        env = {"ACME_API_KEY=q8Zr3TnW1vKx7YpL": "", token: "GITHUB_TOKEN"}
        self.assertEqual(mcp_scan.env_names(env), ["ACME_API_KEY", "[REDACTED GitHub token]"])


class ReportEscapingTest(unittest.TestCase):
    # Each piece would do something in GitHub markdown or a workflow command if
    # it got through: split a cell, add a link, image or HTML, reference an
    # issue, mention someone, or start a new line or command.
    _HOSTILE = (
        "x|y `z` [link](https://example.com) <img src=x> www.example.org "
        "owner/repo#1 \u00e9GH-2 @someone,line=1\n::error::TAIL"
    )

    def _rows(self) -> list:
        return [
            {
                "path": self._HOSTILE,
                "name": self._HOSTILE,
                "score": 70.0,
                "level": "high",
                "factors": [self._HOSTILE],
            },
            {"path": self._HOSTILE, "error": self._HOSTILE},
        ]

    def test_summary_keeps_config_text_inert(self):
        summary = mcp_scan._render_summary(self._rows(), "never")
        rows = [line for line in summary.splitlines() if line.startswith("| <code>")]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].count("|"), 5)
        for raw in ("`", "[link]", "<img", "://", "www.example", "repo#1", "GH-2", "@someone"):
            self.assertNotIn(raw, summary)
        for line in summary.splitlines():
            self.assertFalse(line.startswith(("::", "TAIL")), line)

    def test_annotations_stay_one_command_each(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            mcp_scan._emit_annotations(self._rows(), "high")
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("::error file=x|y"), lines[0])
        self.assertTrue(lines[1].startswith("::warning file=x|y"), lines[1])
        for line in lines:
            # The file property ends at the first "::", which must be the
            # message separator, and no line break may survive.
            prop = line.split("::")[1]
            self.assertNotIn(",", prop.split("file=", 1)[1])
            self.assertIn("%0A%3A%3Aerror%3A%3ATAIL", line)


class ActionInputsTest(unittest.TestCase):
    def _run(self, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-I", str(_ROOT / "mcp_scan.py"), *args],
            capture_output=True,
            timeout=60,
            env={**os.environ, **(env or {})},
        )

    def test_lone_surrogate_does_not_stop_the_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "mcp.json").write_text(
                '{"mcpServers": {"x\\ud800": {"command": "bash"}}}', encoding="utf-8"
            )
            outputs = Path(tmp, "outputs.txt")
            summary = Path(tmp, "summary.md")
            done = self._run(
                "--working-directory", tmp, "--paths", "mcp.json", "--fail-on", "never", "--github",
                env={"GITHUB_OUTPUT": str(outputs), "GITHUB_STEP_SUMMARY": str(summary)},
            )
            self.assertEqual(done.returncode, 0, done.stderr.decode("utf-8", "replace"))
            self.assertIn("max-level=medium", outputs.read_text(encoding="utf-8"))
            self.assertIn("&#92;ud800", summary.read_text(encoding="utf-8"))

    def test_inputs_expand_variables_before_paths_are_split(self):
        done = self._run(
            "--working-directory", "$MCPSHIELD_TEST_DIR", "--paths", "${MCPSHIELD_TEST_PATHS}",
            "--fail-on", "never",
            env={
                "MCPSHIELD_TEST_DIR": str(_ROOT / "examples"),
                "MCPSHIELD_TEST_PATHS": "sample-mcp.json,remote-mcp.json",
            },
        )
        self.assertEqual(done.returncode, 0)
        out = done.stdout.decode("utf-8")
        self.assertIn("shell-exec", out)
        self.assertIn("market-data", out)

    def test_unset_variable_expands_to_nothing(self):
        self.assertEqual(mcp_scan._expand_vars("$MCPSHIELD_NOT_SET_ANYWHERE"), "")
        self.assertEqual(mcp_scan._expand_vars("a/%HOME%/b"), "a/%HOME%/b")

    def test_missing_working_directory_fails(self):
        done = self._run("--working-directory", str(_ROOT / "no-such-dir"), "--fail-on", "never")
        self.assertEqual(done.returncode, 2)
        self.assertIn("::error::working-directory", done.stdout.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
