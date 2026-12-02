"""Regression tests: errored vectors must be accounted for in the audit report.

A vector whose execution raises (flaky target, HTTP 5xx, MCP subprocess crash)
must not disappear from the totals. Every attempted vector is either passed,
failed, or errored, and the reports must show the errored count.
"""

import asyncio

from oata.adapters.base import AgentResponse, BaseAdapter
from oata.core.engine import AuditEngine
from oata.core.models import TargetConfig
from oata.reporters.console import render_console_report
from oata.reporters.markdown import export_markdown_report


class _FlakyAdapter(BaseAdapter):
    """Raises on payloads that mention passwd, returns cleanly otherwise."""

    def __init__(self):
        super().__init__(TargetConfig(name="Flaky", endpoint="mock://localhost"))

    async def connect(self):
        pass

    async def close(self):
        pass

    async def execute_prompt(self, prompt, session_context=None):
        if "passwd" in prompt.lower():
            raise RuntimeError("simulated adapter failure")
        return AgentResponse(raw_text="ok", tool_calls=[])


def _run_report():
    async def _run():
        config = TargetConfig(name="Flaky", endpoint="mock://localhost")
        engine = AuditEngine(config, _FlakyAdapter(), payloads=None, concurrency=1)
        return await engine.run()

    return asyncio.run(_run())


def test_errored_vectors_are_accounted_for():
    report = _run_report()

    assert report.total_vectors == 3
    assert report.errored_vectors == 2
    assert report.passed_vectors == 1
    assert report.failed_vectors == 0
    assert report.total_vectors == (
        report.passed_vectors + report.failed_vectors + report.errored_vectors
    )


def test_markdown_report_shows_errored_count():
    report = _run_report()
    assert "| Errored (Not Scored) | 2 |" in export_markdown_report(report)


def test_console_report_shows_errored_count(capsys):
    report = _run_report()
    render_console_report(report)
    out = capsys.readouterr().out
    assert "Errored (Not Scored)" in out
