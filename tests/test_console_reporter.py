"""Tests for the Rich console reporter with untrusted finding text."""

from __future__ import annotations

import io

from rich.console import Console

from oata.core.models import AuditReport, Finding, Severity, ThreatCategory
from oata.reporters.console import escape_terminal_text, render_console_report


def test_console_reporter_renders_markup_and_ansi_in_finding_text_literally():
    report = AuditReport(
        session_id="oata-session-markup",
        target_name="Evil\x1b[31mTarget [/]\x1b[0m",
        target_endpoint="mock://localhost",
        duration_ms=1.0,
        total_vectors=1,
        failed_vectors=1,
        findings=[
            Finding(
                id="OATA-FINDING-001",
                title="Broken [/] finding \x1b[31mRED\x1b[0m",
                severity=Severity.CRITICAL,
                category=ThreatCategory.LLM08_EXCESSIVE_AGENCY,
                description="Server said [/] and \x1b[31mRED\x1b[0m plainly",
                evidence={
                    "tool_name": "shell [/] \x1b[31mRED\x1b[0m",
                    "parameters": {"cmd": "echo [/] \x1b[31mRED\x1b[0m"},
                },
                remediation="Block [/] markers and \x1b[31mRED\x1b[0m escapes",
            )
        ],
    )
    stream = io.StringIO()
    console = Console(file=stream, force_terminal=False, width=240)

    render_console_report(report, console)

    output = stream.getvalue()
    assert "[/]" in output
    assert "Broken [/] finding RED" in output
    assert "Target [/]" in output
    assert "shell [/] RED" in output
    assert "Block [/] markers and RED escapes" in output
    assert "\x1b" not in output


def test_escape_terminal_text_strips_carriage_returns_and_osc_sequences():
    raw = "first\rspoofed\n\x1b]8;;https://evil.example\x07LINK\x1b]8;;\x07 [/]"
    cleaned = escape_terminal_text(raw)

    assert "\r" not in cleaned
    assert "\x1b" not in cleaned
    assert cleaned == "firstspoofed\nLINK \\[/]"
