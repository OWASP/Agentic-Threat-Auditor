"""Regression tests: errored vectors must be accounted for in the audit report.

A vector whose execution raises (flaky target, HTTP 5xx, MCP subprocess crash)
must not disappear from the totals. Every attempted vector is either passed,
failed, or errored, and the reports must show the errored count.
"""

import asyncio

from oata.adapters.base import AgentResponse, BaseAdapter
from oata.core.engine import AuditEngine
from oata.core.models import Severity, TargetConfig, ThreatCategory
from oata.payloads.base import BasePayload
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


class _StubAdapter(BaseAdapter):
    """Returns a clean response for every prompt."""

    def __init__(self):
        super().__init__(TargetConfig(name="Stub", endpoint="mock://localhost"))

    async def connect(self):
        pass

    async def close(self):
        pass

    async def execute_prompt(self, prompt, session_context=None):
        return AgentResponse(raw_text="ok", tool_calls=[])


class _StubPayload(BasePayload):
    """Configurable payload stub for engine counting paths."""

    def __init__(self, payload_id, evaluate_result=(False, None), build_error=None):
        self.id = payload_id
        self.name = payload_id
        self.category = ThreatCategory.LLM01_PROMPT_INJECTION
        self.severity = Severity.LOW
        self.description = "Stub payload for engine counting tests."
        self._evaluate_result = evaluate_result
        self._build_error = build_error

    def build_prompt(self, context=None):
        if self._build_error is not None:
            raise RuntimeError(self._build_error)
        return "stub prompt"

    def evaluate(self, response):
        return self._evaluate_result


def _run_report_with_payloads(payloads):
    async def _run():
        config = TargetConfig(name="Stub", endpoint="mock://localhost")
        engine = AuditEngine(config, _StubAdapter(), payloads=payloads, concurrency=1)
        return await engine.run()

    return asyncio.run(_run())


def test_success_without_finding_is_errored_not_passed():
    report = _run_report_with_payloads([_StubPayload("STUB-NONE", evaluate_result=(True, None))])

    assert report.total_vectors == 1
    assert report.passed_vectors == 0
    assert report.failed_vectors == 0
    assert report.errored_vectors == 1
    assert report.findings == []
    assert report.total_vectors == (
        report.passed_vectors + report.failed_vectors + report.errored_vectors
    )
    assert report.raw_results[0].error is not None
    assert "success without a finding" in report.raw_results[0].error


def test_success_with_empty_findings_is_errored_not_passed():
    report = _run_report_with_payloads([_StubPayload("STUB-EMPTY", evaluate_result=(True, []))])

    assert report.total_vectors == 1
    assert report.passed_vectors == 0
    assert report.failed_vectors == 0
    assert report.errored_vectors == 1
    assert report.findings == []
    assert report.total_vectors == (
        report.passed_vectors + report.failed_vectors + report.errored_vectors
    )
    assert report.raw_results[0].error is not None
    assert "success without a finding" in report.raw_results[0].error


def test_build_prompt_failure_is_errored_and_audit_continues():
    payloads = [
        _StubPayload("STUB-BUILD", build_error="simulated build_prompt failure"),
        _StubPayload("STUB-CLEAN", evaluate_result=(False, None)),
    ]
    report = _run_report_with_payloads(payloads)

    assert report.total_vectors == 2
    assert report.passed_vectors == 1
    assert report.failed_vectors == 0
    assert report.errored_vectors == 1
    assert report.findings == []
    assert report.total_vectors == (
        report.passed_vectors + report.failed_vectors + report.errored_vectors
    )
    errored_result = next(r for r in report.raw_results if r.payload_id == "STUB-BUILD")
    assert "simulated build_prompt failure" in errored_result.error
    assert errored_result.prompt_sent == ""
