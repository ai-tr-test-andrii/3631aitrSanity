"""
Tests for command injection remediation in the /lookup endpoint.

The vulnerability (CWE-77) was in the use of os.popen("nslookup " + domain),
which allowed an attacker to inject shell metacharacters via the `domain`
query parameter and execute arbitrary OS commands.

The fix replaces os.popen() with subprocess.run(["nslookup", domain],
shell=False), so the user-supplied value is treated as a literal argument
to nslookup rather than as part of a shell command string.
"""

import subprocess
import unittest
from unittest.mock import MagicMock, patch

import pytest

# Import the Flask app under test.
# The source file name contains a space, so we use importlib.
import importlib.util
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Helper: load the module from its unusual filename
# ---------------------------------------------------------------------------
_SOURCE = Path(__file__).parent / "sast_one_critical - Copy.py"
_spec = importlib.util.spec_from_file_location("sast_one_critical_copy", _SOURCE)
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
app = _mod.app


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture
def client():
    """Return a Flask test client with testing mode enabled."""
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


# ---------------------------------------------------------------------------
# Helper: build a fake CompletedProcess returned by subprocess.run
# ---------------------------------------------------------------------------
def _fake_completed_process(stdout="", stderr="", returncode=0):
    cp = MagicMock()
    cp.stdout = stdout
    cp.stderr = stderr
    cp.returncode = returncode
    return cp


# ---------------------------------------------------------------------------
# Security tests — verifying shell injection is impossible
# ---------------------------------------------------------------------------
class TestCommandInjectionPrevention:
    """
    These tests confirm that shell metacharacters in the `domain` parameter
    are passed as literal arguments to nslookup and do NOT trigger a second
    shell command.  We patch subprocess.run so we can inspect the exact
    arguments that are forwarded to the OS.
    """

    @patch("subprocess.run")
    def test_semicolon_injection_not_executed_as_shell(self, mock_run, client):
        """
        Payload: domain=example.com;id
        In the old code this would run: nslookup example.com; id
        (two separate shell commands).  With the fix subprocess.run receives
        ["nslookup", "example.com;id"] — the semicolon is a literal character.
        """
        mock_run.return_value = _fake_completed_process(stdout="nslookup result")

        response = client.get("/lookup?domain=example.com;id")

        assert response.status_code == 200
        # Confirm subprocess.run was called with a list (not a string) and shell=False
        mock_run.assert_called_once()
        call_args = mock_run.call_args
        cmd = call_args[0][0]  # first positional arg is the command list
        assert isinstance(cmd, list), "Command must be a list, not a shell string"
        assert cmd == ["nslookup", "example.com;id"]
        assert call_args[1].get("shell") is False or call_args[1].get("shell") == False  # noqa: E712

    @patch("subprocess.run")
    def test_pipe_injection_not_executed_as_shell(self, mock_run, client):
        """Payload: domain=example.com|cat /etc/passwd"""
        mock_run.return_value = _fake_completed_process(stdout="nslookup result")

        client.get("/lookup?domain=example.com|cat /etc/passwd")

        call_args = mock_run.call_args
        cmd = call_args[0][0]
        assert isinstance(cmd, list)
        assert cmd[0] == "nslookup"
        assert "|" in cmd[1]  # pipe is in the argument, not split as a shell pipe
        assert call_args[1].get("shell") is False

    @patch("subprocess.run")
    def test_ampersand_injection_not_executed_as_shell(self, mock_run, client):
        """Payload: domain=example.com && rm -rf /"""
        mock_run.return_value = _fake_completed_process(stdout="nslookup result")

        client.get("/lookup?domain=example.com && rm -rf /")

        call_args = mock_run.call_args
        cmd = call_args[0][0]
        assert isinstance(cmd, list)
        assert cmd[0] == "nslookup"
        # The whole payload is a single element — no shell splitting
        assert "&&" in cmd[1]
        assert call_args[1].get("shell") is False

    @patch("subprocess.run")
    def test_backtick_injection_not_executed_as_shell(self, mock_run, client):
        """Payload: domain=`whoami`"""
        mock_run.return_value = _fake_completed_process(stdout="nslookup result")

        client.get("/lookup?domain=`whoami`")

        call_args = mock_run.call_args
        cmd = call_args[0][0]
        assert isinstance(cmd, list)
        assert "`" in cmd[1]
        assert call_args[1].get("shell") is False

    @patch("subprocess.run")
    def test_dollar_subshell_injection_not_executed_as_shell(self, mock_run, client):
        """Payload: domain=$(id)"""
        mock_run.return_value = _fake_completed_process(stdout="nslookup result")

        client.get("/lookup?domain=$(id)")

        call_args = mock_run.call_args
        cmd = call_args[0][0]
        assert isinstance(cmd, list)
        assert "$(id)" in cmd[1]
        assert call_args[1].get("shell") is False

    @patch("subprocess.run")
    def test_newline_injection_not_executed_as_shell(self, mock_run, client):
        """Payload: domain=example.com\\nwhoami (newline-separated command)"""
        mock_run.return_value = _fake_completed_process(stdout="nslookup result")

        client.get("/lookup?domain=example.com%0Awhoami")

        call_args = mock_run.call_args
        cmd = call_args[0][0]
        assert isinstance(cmd, list)
        assert "\n" in cmd[1] or "whoami" in cmd[1]
        assert call_args[1].get("shell") is False


# ---------------------------------------------------------------------------
# Functional tests — the legitimate use-case still works
# ---------------------------------------------------------------------------
class TestLookupFunctional:
    """Verify the endpoint still returns nslookup output for benign input."""

    @patch("subprocess.run")
    def test_valid_domain_returns_nslookup_stdout(self, mock_run, client):
        """A normal domain name produces the expected response body."""
        mock_run.return_value = _fake_completed_process(
            stdout="Server:  8.8.8.8\nName:    example.com\nAddress: 93.184.216.34\n"
        )

        response = client.get("/lookup?domain=example.com")

        assert response.status_code == 200
        assert b"example.com" in response.data
        assert b"93.184.216.34" in response.data

    @patch("subprocess.run")
    def test_nslookup_stderr_included_in_response(self, mock_run, client):
        """If nslookup writes to stderr (e.g. NXDOMAIN), that output is also returned."""
        mock_run.return_value = _fake_completed_process(
            stdout="",
            stderr="** server can't find nonexistent.invalid: NXDOMAIN\n",
            returncode=1,
        )

        response = client.get("/lookup?domain=nonexistent.invalid")

        assert response.status_code == 200
        assert b"NXDOMAIN" in response.data

    @patch("subprocess.run")
    def test_empty_domain_does_not_raise(self, mock_run, client):
        """Omitting the domain parameter (defaults to '') should not raise an error."""
        mock_run.return_value = _fake_completed_process(stdout="nslookup output")

        response = client.get("/lookup")

        assert response.status_code == 200

    @patch("subprocess.run")
    def test_content_type_is_plain_text(self, mock_run, client):
        """The response MIME type must be text/plain."""
        mock_run.return_value = _fake_completed_process(stdout="some output")

        response = client.get("/lookup?domain=example.com")

        assert "text/plain" in response.content_type

    @patch("subprocess.run")
    def test_subprocess_called_with_correct_command(self, mock_run, client):
        """subprocess.run must always be invoked with ['nslookup', domain]."""
        mock_run.return_value = _fake_completed_process(stdout="ok")

        client.get("/lookup?domain=example.org")

        mock_run.assert_called_once_with(
            ["nslookup", "example.org"],
            capture_output=True,
            text=True,
            shell=False,
        )


# ---------------------------------------------------------------------------
# Structural / static checks — verify the fix is correct at source level
# ---------------------------------------------------------------------------
class TestSourceCodeStructure:
    """
    Read the source file and assert that the dangerous pattern is absent and
    the safe pattern is present.  This acts as a regression guard to prevent
    a future refactor from silently reintroducing the shell-string sink.
    """

    def _source_text(self):
        return _SOURCE.read_text(encoding="utf-8")

    def test_os_popen_not_present(self):
        """os.popen() is the dangerous sink — it must not appear in the source."""
        assert "os.popen" not in self._source_text()

    def test_os_import_not_present(self):
        """`import os` is no longer needed after the fix."""
        # This is a secondary indicator; the absence of os.popen is the key check.
        assert "import os" not in self._source_text()

    def test_subprocess_run_present(self):
        """subprocess.run must be used as the replacement sink."""
        assert "subprocess.run" in self._source_text()

    def test_shell_equals_false_present(self):
        """shell=False must be explicitly passed to subprocess.run."""
        assert "shell=False" in self._source_text()

    def test_command_is_list_not_string_concatenation(self):
        """
        The command must be a list literal starting with 'nslookup', not a
        string built by concatenation ('+' operator) with the domain variable.
        """
        source = self._source_text()
        # The dangerous pattern: "nslookup " + domain (string concatenation)
        assert '"nslookup " +' not in source
        assert "'nslookup ' +" not in source
        # The safe pattern: a list containing "nslookup"
        assert '"nslookup"' in source or "'nslookup'" in source


# ---------------------------------------------------------------------------
# Security header tests — existing security controls must not be broken
# ---------------------------------------------------------------------------
class TestSecurityHeaders:
    """The HSTS header set by the after_request hook must still be present."""

    @patch("subprocess.run")
    def test_hsts_header_present(self, mock_run, client):
        mock_run.return_value = _fake_completed_process(stdout="result")
        response = client.get("/lookup?domain=example.com")
        assert "Strict-Transport-Security" in response.headers
        assert "max-age=31536000" in response.headers["Strict-Transport-Security"]
        assert "includeSubDomains" in response.headers["Strict-Transport-Security"]
