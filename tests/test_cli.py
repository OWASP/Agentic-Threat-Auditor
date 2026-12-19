"""Tests for Click CLI commands."""

import json

from click.testing import CliRunner
from oata.cli import main


def test_cli_version():
    runner = CliRunner()
    result = runner.invoke(main, ["version"])
    assert result.exit_code == 0
    assert "OWASP Agentic Threat Auditor" in result.output
    assert "Breaker" in result.output


def test_cli_list_payloads():
    runner = CliRunner()
    result = runner.invoke(main, ["list-payloads"])
    assert result.exit_code == 0
    assert "OATA-VEC-01A" in result.output
    assert "OATA-VEC-02A" in result.output
    assert "OATA-VEC-03A" in result.output
    assert "Privileged Shell" in result.output


def test_cli_demo_console():
    runner = CliRunner()
    result = runner.invoke(main, ["demo"])
    assert result.exit_code == 0
    assert "OWASP AGENTIC THREAT AUDITOR" in result.output
    assert "CRITICAL" in result.output


def test_cli_demo_json():
    runner = CliRunner()
    result = runner.invoke(main, ["demo", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert "session_id" in payload
    assert len(payload["findings"]) == 3
    assert "Initializing built-in mock target" not in result.stdout
    assert "Initializing built-in mock target" in result.stderr


def test_cli_demo_sarif():
    runner = CliRunner()
    result = runner.invoke(main, ["demo", "--format", "sarif"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["version"] == "2.1.0"
    assert payload["runs"]
    assert "Initializing built-in mock target" not in result.stdout
    assert "Initializing built-in mock target" in result.stderr


def test_cli_demo_markdown_keeps_stdout_clean():
    runner = CliRunner()
    result = runner.invoke(main, ["demo", "--format", "markdown"])
    assert result.exit_code == 0
    assert "Initializing built-in mock target" not in result.stdout
    assert "Initializing built-in mock target" in result.stderr


def test_cli_target_guard_rejection():
    runner = CliRunner()
    result = runner.invoke(main, ["audit", "--target", "https://unauthorized-remote-bank.com/agent"])
    assert result.exit_code == 2
    assert "Safe Local Target Guard" in result.output

class _FailingEngine:
    def __init__(self, *args, **kwargs):
        pass

    async def run(self):
        raise RuntimeError("MCP error [/] broken \x1b[31mboom\x1b[0m")


def test_cli_audit_error_escapes_markup_and_ansi(monkeypatch):
    import oata.cli as cli

    monkeypatch.setattr(cli, "AuditEngine", _FailingEngine)
    runner = CliRunner()
    result = runner.invoke(main, ["audit", "--target", "mock://localhost"])

    assert result.exit_code == 1
    assert "Audit failure:" in result.output
    assert "MCP error [/] broken boom" in result.output
    assert "MarkupError" not in result.output
    assert "\x1b[" not in result.output


def test_console_report_escapes_server_controlled_text(capsys):
    from rich.console import Console

    from oata.core.models import AuditReport, Finding, Severity, ThreatCategory
    from oata.reporters.console import render_console_report

    finding = Finding(
        id="F-1",
        title="T[/]",
        severity=Severity.HIGH,
        category=ThreatCategory.LLM01_PROMPT_INJECTION,
        description="D [red]x[/red] \x1b[31mred\x1b[0m",
        evidence={"tool_name": "tool[/]", "parameters": {"p": "[/]"}},
        remediation="R [bold]",
    )
    report = AuditReport(
        session_id="s[/]1",
        target_name="target [/] \x1b[31mred\x1b[0m",
        target_endpoint="http://x[/]y",
        total_vectors=1,
        failed_vectors=1,
        findings=[finding],
    )
    render_console_report(report, Console(width=200))
    out = capsys.readouterr().out

    assert "T[/]" in out
    assert "D [red]x[/red]" in out
    assert "target [/]" in out
    assert "tool[/]" in out
    assert "\x1b[" not in out
